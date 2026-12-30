package github

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Identity is what a sandbox has on GitHub. It is kept with its secrets.
type Identity struct {
	// Tokens are those that its owner gave and that GitHub may still take, the last one at the end. destroy has them all revoked.
	Tokens []string `json:"tokens"`
	// InUse is the one of them that Check accepted, and the only one that the proxy adds. What follows is what Check said of it.
	InUse     string    `json:"inUse"`
	Expires   time.Time `json:"expires"`
	Bot       string    `json:"bot"`
	ID        int64     `json:"id"` // the bot's, which its commits' address holds
	Upstreams []Repo    `json:"upstreams"`
	Forks     []Repo    `json:"forks"`
	Private   bool      `json:"private"` // the upstreams, and so the forks
	Own       bool      `json:"own"`     // it is its owner's account, not the bot's: the forks are then the upstreams themselves
}

// Token gives the token in use, or nothing.
func (i *Identity) Token() string {
	if i == nil {
		return ""
	}
	return i.InUse
}

// Drop forgets a token that GitHub refuses.
func (i *Identity) Drop(token string) {
	i.Tokens = slices.DeleteFunc(i.Tokens, func(one string) bool { return one == token })
	if i.InUse == token {
		i.InUse = ""
	}
}

// Same refuses the identity of another account than before: what was pushed as the first one would be out of sight at destroy.
func (i *Identity) Same(before *Identity) error {
	if before.ID != 0 && (before.ID != i.ID || before.Own != i.Own) {
		return unfit("it is of %s, and this sandbox worked as %s until now: a new sandbox can have it", i.Bot, before.Bot)
	}
	return nil
}

// Keeps refuses a config that would open a way out for the code that a sandbox can still hold: one that worked on the private
// repos of an organization works on nothing else.
func (i *Identity) Keeps(want Want) error {
	if i == nil || !i.Private || len(i.Upstreams) == 0 {
		return nil
	}
	org, _, _ := strings.Cut(i.Upstreams[0].Name, "/")
	if !want.Private || slices.ContainsFunc(want.Upstreams, func(up string) bool {
		owner, _, _ := strings.Cut(up, "/")
		return !strings.EqualFold(owner, org)
	}) {
		return fmt.Errorf("this sandbox worked on private repos of %s, whose code it can still hold: work on anything else in a new one", org)
	}
	return nil
}

// Want is what a sandbox's config asks for.
type Want struct {
	Repos     []string // only read
	Upstreams []string
	Private   bool                // the upstreams, all of one organization, or of the account with Own
	Own       bool                // with its owner's account, and no fork
	Bases     map[string][]string // with Own, the branches that pull requests go into, by upstream: its default one if it has no entry
}

// Scope is the only one that the token has: with public_repo, no private repo is in reach (docs/adr/0003-github-identity.md).
func (w Want) Scope() string {
	if w.Private {
		return "repo"
	}
	return "public_repo"
}

// ErrRefused says that GitHub takes a token no more: it was revoked, or its time is over.
var ErrRefused = errors.New("GitHub refuses this token")

// UnfitError says why a token is not one for a sandbox. Its owner has to make another one, and revoke it.
type UnfitError struct{ why string }

func (e *UnfitError) Error() string { return e.why }

func unfit(format string, args ...any) error { return &UnfitError{fmt.Sprintf(format, args...)} }

var classic = regexp.MustCompile(`^ghp_[A-Za-z0-9]{36,250}$`)

// marks are what Windows' tools add around a text: in UTF-16, one byte in two is zero.
var marks = strings.NewReplacer("\x00", "", "\xff\xfe", "", "\xfe\xff", "", "\ufeff", "")

// ReadToken finds the token in what its owner hands over. A text that looks like no login of GitHub's at all is no token yet.
func ReadToken(text string) (string, bool) {
	text = strings.TrimSpace(marks.Replace(text))
	return text, classic.MatchString(text) || strings.HasPrefix(text, "github_pat_") && len(text) > 60 && !strings.ContainsAny(text, " \t\r\n")
}

// account reads the API as the bot, before a sandbox does.
type account struct {
	client *http.Client
	token  string
}

func newAccount(client *http.Client, token string) *account {
	own := *client
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // a repo that moved is not the one listed
	if own.Timeout == 0 {
		own.Timeout = 30 * time.Second
	}
	return &account{&own, token}
}

// read gives an answer of the API. Its errors never quote the answer.
func (a *account) read(ctx context.Context, path string, into any) (http.Header, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+apiHost+path, nil)
	if err != nil {
		return nil, err
	}
	answer, err := a.do(r)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()                                 //nolint:errcheck // only read
	b, err := io.ReadAll(io.LimitReader(answer.Body, 64<<20)) // a sandbox can push thousands of branches
	switch {
	case answer.StatusCode == http.StatusUnauthorized:
		return nil, ErrRefused
	case answer.StatusCode != http.StatusOK:
		return nil, &statusError{path, answer.StatusCode, bytes.Contains(b, []byte(noRight))}
	case err != nil || json.Unmarshal(b, into) != nil:
		return nil, fmt.Errorf("the answer of GitHub to %s cannot be read", path)
	}
	return answer.Header, nil
}

func (a *account) do(r *http.Request) (*http.Response, error) {
	if a.token != "" {
		r.Header.Set("Authorization", "Bearer "+a.token)
	}
	r.Header.Set("Accept", "application/vnd.github+json")
	answer, err := a.client.Do(r)
	if err != nil {
		return nil, fmt.Errorf("GitHub does not answer: %w", err)
	}
	return answer, nil
}

type statusError struct {
	path    string
	status  int
	noRight bool // GitHub says that the token has no right to it
}

// noRight is how GitHub says that a fine-grained token lacks a right (seen on 2026-12-29).
const noRight = "Resource not accessible by personal access token"

func (e *statusError) Error() string { return fmt.Sprintf("GitHub answers %d to %s", e.status, e.path) }

// Revoked says whether GitHub takes a token no more.
func Revoked(ctx context.Context, client *http.Client, token string) (bool, error) {
	var bot user
	_, err := newAccount(client, token).read(ctx, "/user", &bot)
	if errors.Is(err, ErrRefused) {
		return true, nil
	}
	return false, err
}

type repo struct {
	Name    string `json:"full_name"`
	ID      string `json:"node_id"`
	Private *bool  `json:"private"`
	Fork    bool   `json:"fork"`
	Owner   owner  `json:"owner"`
	Parent  *repo  `json:"parent"`
	May     may    `json:"permissions"`
}

type owner struct {
	user
	Type string `json:"type"`
}

// may is what the account of the token can do on a repo, by GitHub's names.
type may map[string]bool

// onlyRead says whether it is the Read role: a name that this version does not know counts as more.
func (m may) onlyRead() bool {
	for what, yes := range m {
		if yes && what != "pull" {
			return false
		}
	}
	return m["pull"]
}

func (r *repo) public() bool { return r.Private != nil && !*r.Private }

// is says whether this is a repo that still has this name, and is private or public as it should.
func (r *repo) is(name string, private bool) bool {
	return r.Private != nil && *r.Private == private && r.ID != "" && strings.EqualFold(r.Name, name)
}

// Check reads what a token opens, and refuses one that opens more than a sandbox needs. It gives what the proxy's rules need:
// the bot, the upstreams, and the bot's forks of them.
func Check(ctx context.Context, client *http.Client, token string, want Want) (*Identity, error) {
	if want.Own {
		return checkOwn(ctx, client, token, want)
	}
	if !classic.MatchString(token) {
		return nil, unfit("this is not a classic token: a fine-grained one cannot open a pull request on a repo where the bot has no role")
	}
	a := newAccount(client, token)
	var bot struct {
		user
		ID int64 `json:"id"`
	}
	h, err := a.read(ctx, "/user", &bot)
	if err != nil {
		return nil, err
	}
	if bot.Login == "" || bot.ID <= 0 {
		return nil, errors.New("GitHub does not say whose token this is")
	}
	if scopes := h.Get("X-Oauth-Scopes"); scopes != want.Scope() {
		return nil, unfit("the scopes of this token are %q, and must be %s alone", scopes, want.Scope())
	}
	expires, err := expiry(h.Get("Github-Authentication-Token-Expiration"))
	if err != nil {
		return nil, err
	}
	own, err := a.own(ctx, bot.Login, want)
	if err != nil {
		return nil, err
	}
	i := &Identity{Tokens: []string{token}, InUse: token, Expires: expires, Bot: bot.Login, ID: bot.ID, Private: want.Private}
	for _, name := range want.Repos {
		if _, err := a.repo(ctx, name, false); err != nil {
			return nil, err
		}
	}
	for _, name := range want.Upstreams {
		r, err := a.repo(ctx, name, want.Private)
		if err != nil {
			return nil, err
		}
		if want.Private {
			if err := a.outsider(ctx, bot.Login, r); err != nil {
				return nil, err
			}
		}
		up := &Repo{r.Name, r.ID}
		fork, err := a.forkOf(ctx, bot.Login, name, own, want.Private)
		if err != nil {
			return nil, err
		}
		i.Upstreams, i.Forks = append(i.Upstreams, *up), append(i.Forks, *fork)
	}
	if want.Private { // each fork is of one upstream, so any other one is of a repo that the config does not name
		for _, name := range own {
			if !named(i.Forks, name) {
				return nil, fmt.Errorf("this token sees a private repo that is no fork of an upstream of the config, %s", name)
			}
		}
	}
	return i, nil
}

// outsider refuses a private upstream where GitHub would let the bot do more than read. Its errors do not have the token
// revoked: another one would see the same.
func (a *account) outsider(ctx context.Context, bot string, up *repo) error {
	org, _, _ := strings.Cut(up.Name, "/")
	if up.Owner.Type != "Organization" {
		return fmt.Errorf("identities.github: %s is of no organization: a private repo of a personal account gives its collaborators more than the Read role", up.Name)
	}
	if !up.May.onlyRead() {
		return fmt.Errorf("the account of this token, %s, can do more than read on %s, or GitHub does not say: give it the Read role there", bot, up.Name)
	}
	_, err := a.read(ctx, "/orgs/"+org+"/members/"+url.PathEscape(bot), &struct{}{})
	var status *statusError
	switch {
	case errors.As(err, &status) && status.status == http.StatusNotFound:
		return nil
	case errors.As(err, &status) && status.status == http.StatusNoContent:
		return fmt.Errorf("the account of this token, %s, is a member of %s: make it an outside collaborator", bot, org)
	case err == nil:
		return fmt.Errorf("GitHub does not say in a way that this version reads whether %s is a member of %s", bot, org)
	}
	return err
}

func expiry(text string) (time.Time, error) {
	if text == "" {
		return time.Time{}, unfit("this token never expires: give it an end")
	}
	for _, layout := range []string{"2006-01-02 15:04:05 UTC", "2006-01-02 15:04:05 -0700"} {
		if t, err := time.Parse(layout, text); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("GitHub does not say when this token ends in a way that this version reads")
}

const (
	perPage  = 100
	maxPages = 10
)

// own gives the names of the bot's repos: its forks, and nothing else. A role on another repo would be one more way to write
// that GitHub does not refuse. With private upstreams, where the bot has the Read role, it gives the private ones only.
func (a *account) own(ctx context.Context, bot string, want Want) ([]string, error) {
	all, err := a.all(ctx, "/user/repos")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(all))
	for _, r := range all {
		switch {
		case want.Private && slices.ContainsFunc(want.Upstreams, func(up string) bool { return r.is(up, true) }):
			continue // its role is looked at with the rest of it
		case want.Private && r.public() && slices.ContainsFunc(want.Upstreams, func(up string) bool { return strings.EqualFold(r.Name, up) }):
			return nil, fmt.Errorf("identities.github: %s is public now, and the config says private", r.Name) // no other token would see it otherwise
		case want.Private && !r.public() && !strings.EqualFold(r.Owner.Login, bot):
			return nil, fmt.Errorf("this token sees a private repo that is no upstream of the config, %s: name it there, or end the access of %s", r.Name, bot)
		case !want.Private && !r.public():
			return nil, unfit("this token sees a private repo, %s", r.Name)
		case !strings.EqualFold(r.Owner.Login, bot):
			return nil, unfit("the account of this token, %s, has a role on %s: the bot has none on any repo but its forks", bot, r.Name)
		case !r.Fork:
			return nil, unfit("%s is a repo of the account of this token, %s, and no fork: is it the bot's?", r.Name, bot)
		}
		if r.public() != want.Private {
			names = append(names, r.Name)
		}
	}
	return names, nil
}

// all gives every repo of a list.
func (a *account) all(ctx context.Context, from string) ([]repo, error) {
	var all []repo
	for page := 1; page <= maxPages; page++ {
		var some []repo
		if _, err := a.read(ctx, fmt.Sprintf("%s?per_page=%d&page=%d", from, perPage, page), &some); err != nil {
			return nil, err
		}
		for _, r := range some {
			if !repoName.MatchString(r.Name) {
				return nil, errors.New("GitHub names a repo in a way that this version does not read")
			}
		}
		if all = append(all, some...); len(some) < perPage {
			return all, nil
		}
	}
	return nil, fmt.Errorf("the bot has more than %d repos", perPage*maxPages)
}

// repo reads a repo of the config, which must be public or private as it says, and still have this name.
func (a *account) repo(ctx context.Context, name string, private bool) (*repo, error) {
	var r repo
	kind := "public"
	if private {
		kind = "private"
	}
	_, err := a.read(ctx, "/repos/"+name, &r)
	var status *statusError
	switch {
	case errors.As(err, &status) && status.status == http.StatusNotFound:
		return nil, fmt.Errorf("identities.github: there is no %s repo %s that this token sees", kind, name)
	case errors.As(err, &status) && status.status == http.StatusMovedPermanently:
		return nil, fmt.Errorf("identities.github: %s has another name now", name)
	case err != nil:
		return nil, err
	case !r.is(name, private):
		return nil, fmt.Errorf("identities.github: GitHub does not give %s as a %s repo", name, kind)
	}
	return &r, nil
}

func (a *account) forkOf(ctx context.Context, bot, upstream string, own []string, private bool) (*Repo, error) {
	for _, name := range own {
		var r repo
		if _, err := a.read(ctx, "/repos/"+name, &r); err != nil {
			return nil, err
		}
		if r.Parent != nil && strings.EqualFold(r.Parent.Name, upstream) && r.is(name, private) {
			return &Repo{r.Name, r.ID}, nil
		}
	}
	return nil, fmt.Errorf("the account of this token, %s, has no fork of %s: if it is the bot, make it by hand, signed in as the bot, then try again", bot, upstream)
}

// Access is what the proxy obeys for this identity, in a sandbox whose branches start with this. With no token in use, GitHub
// is read as anybody can, and nothing is written: destroy still looks at what was pushed. So it is when the token was checked for
// private repos and the config is for public ones, or the other way round, as a start that was interrupted leaves them: its rules
// would be those of the other kind.
func (i *Identity) Access(branches string, want Want) *Access {
	if i.Token() == "" || i.Private != want.Private || i.Own != want.Own {
		return Planned(want)
	}
	a := &Access{Bot: i.Bot, Token: i.Token, Branches: branches, Repos: want.Repos, Upstreams: i.Upstreams, Forks: i.Forks, Private: want.Private, Own: want.Own, Client: &http.Client{}}
	for repo, all := range want.Bases {
		if named(i.Upstreams, repo) { // a start that was interrupted can leave the config of other repos
			if a.Bases == nil {
				a.Bases = map[string][]string{}
			}
			a.Bases[repo] = all
		}
	}
	switch {
	case want.Own:
		a.Again = i.againOwn(a.Client, want)
	case want.Private:
		a.Again = func(ctx context.Context) error {
			_, err := Check(ctx, a.Client, i.Token(), want)
			return err
		}
	}
	return a
}

// Planned is the access of a config with no token.
func Planned(want Want) *Access {
	return &Access{Bot: "bot", Token: func() string { return "" }, Branches: "bot/x-0/", Repos: slices.Concat(want.Repos, want.Upstreams), Private: want.Private, Own: want.Own, Client: &http.Client{}}
}
