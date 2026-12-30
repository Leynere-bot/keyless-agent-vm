// Package github holds what a sandbox may do on GitHub, as the bot, from its forks (docs/plan.md, "Fork mode" and "The
// proxy"): push its own branches to its forks, open pull requests from them on the upstreams, and comment on those.
// Everything else is only read. The proxy adds the token, and only to requests tied to a repo of the sandbox.
package github

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

const (
	apiHost = "api.github.com"
	webHost = "github.com" // git's, and the site's
)

const (
	// Downloads is where GitHub sends whoever downloads a release.
	Downloads = "release-assets.githubusercontent.com"
	// GhVersion is the one of gh that a sandbox gets.
	GhVersion = "2.108.0"
)

// ghDownload are the only files of a repo off the list that a sandbox with private code downloads: so many people do that their
// counters tell nothing.
var ghDownload = regexp.MustCompile(`^/cli/cli/releases/download/v` + regexp.QuoteMeta(GhVersion) + `/gh_` + regexp.QuoteMeta(GhVersion) + `_linux_(amd64|arm64)\.tar\.gz$`)

// Repo is a repo as the API gives it.
type Repo struct {
	Name string // owner/name
	ID   string // node_id, which GraphQL names it by
}

// Access is what the config of a sandbox gives it.
type Access struct {
	Bot       string        // the bot's login
	Token     func() string // the sandbox's own, which can be replaced while it runs
	Branches  string        // what the names of its branches start with: bot/<name>-<id>/
	Repos     []string      // github.repos
	Upstreams []Repo
	Forks     []Repo // the bot's, of the upstreams
	Client    *http.Client
	// Private says that the upstreams are. No other repo is then read, and no answer holds a login to one of them.
	Private bool
	// Own says that Bot is the sandbox's owner: its branches are in the upstreams, which Forks names too.
	Own bool
	// Bases are the branches that pull requests go into with Own, for the upstreams where it is not the default one alone.
	Bases map[string][]string
	// Again checks what the token opens once more while the sandbox runs, or is nil: an owner can raise the bot's role on a
	// private repo, or make it public, without the bot accepting anything.
	Again func(context.Context) error
}

var (
	repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	prefix   = regexp.MustCompile(`^bot/[a-z0-9][a-z0-9-]*-[a-z0-9]+/$`)
	// branch is stricter than git: what is read here must mean the same to GitHub.
	branch = regexp.MustCompile(`^[\pL\pN_#+=@,-][\pL\pN_#+=@,.-]*(/[\pL\pN_#+=@,-][\pL\pN_#+=@,.-]*)*$`)
	number = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
)

type rules struct {
	Access
	client *http.Client

	mu    sync.Mutex
	known map[string]bool // what GitHub answered yes to: an author, which does not change, and a repo that is public

	held chan struct{} // the answers read whole at one time

	writes  chan struct{} // held by the one push, or pull request to open, that is on its way: see waitAlone
	leftFor time.Duration

	turn    chan struct{} // held by the one request that has Again asked
	asked   time.Time     // when it last was
	changed bool          // it failed then
	now     func() time.Time
}

const (
	fresh = time.Hour   // how long what Again said holds
	retry = time.Minute // the same, when it failed
)

// still refuses every request once the token opens something else than it did. It is asked when a request comes, not by a
// clock of its own: a machine that slept looks before it lets one through.
func (g *rules) still(ctx context.Context) error { return g.look(ctx, fresh) }

// stillNow is still before a write, however recent the last look that let requests through. With more than the Read role,
// GitHub runs the workflow of a pull request without an approval, with the agent's code and open internet, and an owner's own
// workflow can trust who comments. It comes once the write is read whole: its sender chooses how long that takes.
func (g *rules) stillNow(ctx context.Context) error { return g.look(ctx, 0) }

// look asks again when the last answer is older than holds.
func (g *rules) look(ctx context.Context, holds time.Duration) error {
	if g.Again == nil {
		return nil
	}
	select {
	case g.turn <- struct{}{}:
		defer func() { <-g.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if g.changed {
		holds = retry
	}
	now := g.now().Round(0) // by the clock on the wall, since the other one can stop with the machine
	if age := now.Sub(g.asked); age < 0 || age >= holds {
		once, end := context.WithTimeout(context.WithoutCancel(ctx), time.Minute) // its answer is for the others too
		defer end()
		g.changed = g.Again(once) != nil
		g.asked = now
	}
	if g.changed { // not why: it can name a repo that this sandbox is not to know of
		return errors.New("GitHub is closed to this sandbox: what its account may do there has changed, or GitHub did not say. Its owner sees why with start")
	}
	return nil
}

// Rules gives the proxy its rules for GitHub's hosts. They name no service: what is written there can become public, so no
// forbidden value is exempt.
func (a Access) Rules() (map[string]*proxy.Rule, error) {
	if a.Bot == "" || a.Token == nil || a.Client == nil || !prefix.MatchString(a.Branches) {
		return nil, errors.New("the GitHub identity misses its account, its token or the name of its branches")
	}
	names := slices.Clone(a.Repos)
	for _, r := range slices.Concat(a.Upstreams, a.Forks) {
		if r.ID == "" {
			return nil, fmt.Errorf("the repo %s has no id", r.Name)
		}
		names = append(names, r.Name)
	}
	for _, name := range names {
		if !repoName.MatchString(name) {
			return nil, fmt.Errorf("%q is not a repo of GitHub", name)
		}
	}
	for _, f := range a.Forks {
		if owner, _, _ := strings.Cut(f.Name, "/"); !strings.EqualFold(owner, a.Bot) {
			return nil, fmt.Errorf("%s is not a fork of the bot's", f.Name)
		}
		if a.Own && !slices.Contains(a.Upstreams, f) {
			return nil, fmt.Errorf("%s is no upstream, and there is no fork with this account", f.Name)
		}
	}
	if a.Own && !a.Private {
		return nil, errors.New("with its owner's account, a sandbox works on private repos only")
	}
	for repo, all := range a.Bases {
		if !a.Own || !named(a.Upstreams, repo) || len(all) == 0 || slices.ContainsFunc(all, func(name string) bool { return !ownBase(name) }) {
			return nil, fmt.Errorf("the branches of %s that pull requests go into cannot be used", repo)
		}
	}
	a.Repos = names
	client := *a.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // a repo that moved is not the one listed
	if client.Timeout == 0 {
		client.Timeout = 30 * time.Second
	}
	g := &rules{Access: a, client: &client, known: map[string]bool{}, held: make(chan struct{}, 16), turn: make(chan struct{}, 1), writes: make(chan struct{}, 1), leftFor: leftFor, now: time.Now}
	all := map[string]*proxy.Rule{
		apiHost: {Admit: g.admitAPI, Body: g.judgeAPI, Last: g.lastAPI, Ended: g.ended, Refusal: refusalAPI, LogPath: true},
		webHost: {Admit: g.admitGit, Body: g.judgePush, Last: g.lastPush, Ended: g.ended, Parts: unpack, Answer: answerPush, Refusal: refusalGit, LogPath: true},
	}
	if a.Private {
		all[apiHost].Answer = g.withoutTokens
	}
	return all, nil
}

// errElsewhere closes a way out: GitHub counts the clones of a repo for its owner, and its downloads for everybody.
var errElsewhere = errors.New("this sandbox works on private repos, so it reads only the repos that its config lists on GitHub: for a tool's, ask its owner to add it to identities.github.repos. " +
	"For the next page of a list, ask for repos/<owner>/<repo>/…?page=2")

func (g *rules) listed(name string) bool {
	return slices.ContainsFunc(g.Repos, func(one string) bool { return strings.EqualFold(one, name) })
}

func (g *rules) upstream(name string) bool { return named(g.Upstreams, name) }

func (g *rules) fork(name string) bool { return named(g.Forks, name) }

func named(repos []Repo, name string) bool {
	return slices.ContainsFunc(repos, func(r Repo) bool { return strings.EqualFold(r.Name, name) })
}

// ownBranch says whether a branch, without refs/heads/, is one that this sandbox may change.
func (g *rules) ownBranch(name string) bool {
	rest, ok := strings.CutPrefix(name, g.Branches)
	return ok && branch.MatchString(rest) && !strings.Contains(rest, "..") && !strings.HasSuffix(rest, ".") && !strings.HasSuffix(rest, ".lock")
}

// ownHead says whether the head of a pull request, "<login>:<branch>", is a branch of this sandbox in the bot's fork.
func (g *rules) ownHead(head string) bool {
	login, name, ok := strings.Cut(head, ":")
	if g.Own && !ok { // in the repo itself, a branch goes by its name alone
		return g.ownBranch(head)
	}
	return ok && strings.EqualFold(login, g.Bot) && g.ownBranch(name)
}

// segments cuts a path that means the same to every reader, and gives nil for another one: the token is added only where
// the repo is sure. The segments stay encoded, so a name spelt in another way is not the one of a rule.
func segments(u *url.URL) []string {
	all := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	if u.Path == "/" {
		return []string{}
	}
	if strings.ContainsAny(u.Path, "\\\x00") {
		return nil
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(u.Path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return nil
		}
	}
	return all
}

// logins are the parameters of a URL that GitHub took a login in.
var logins = []string{"access_token", "client_id", "client_secret"}

func withoutLogin(query string) string {
	if query == "" {
		return ""
	}
	return strings.Join(slices.DeleteFunc(strings.Split(query, "&"), func(pair string) bool {
		for one := range strings.SplitSeq(pair, ";") { // which some servers read as &
			name, _, _ := strings.Cut(one, "=")
			plain, err := url.QueryUnescape(name)
			if err != nil || slices.ContainsFunc(logins, func(login string) bool { return strings.Contains(strings.ToLower(plain), login) }) {
				return true
			}
		}
		return false
	}), "&")
}

func (g *rules) signAPI(r *http.Request) {
	if token := g.Token(); token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
}

func (g *rules) signGit(r *http.Request) {
	if token := g.Token(); token != "" {
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token)))
	}
}

// ask reads something from the API with the sandbox's token, for a rule that depends on it.
func (g *rules) ask(ctx context.Context, path string, into any) error {
	failed := errors.New("GitHub did not answer a question that this request depends on: try again, or check that it exists")
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+apiHost+path, nil) //nolint:gosec // always GitHub's API: the path is made of a listed or checked name and a number
	if err != nil {
		return failed
	}
	g.signAPI(r)
	r.Header.Set("Accept", "application/vnd.github+json")
	answer, err := g.client.Do(r) //nolint:gosec // the same
	if err != nil {
		return failed
	}
	defer answer.Body.Close() //nolint:errcheck // only read
	b, err := io.ReadAll(io.LimitReader(answer.Body, 4<<20))
	if err != nil || answer.StatusCode != http.StatusOK || json.Unmarshal(b, into) != nil {
		return failed
	}
	return nil
}

const maxKnown = 1000

// once asks GitHub a question whose yes stays true.
func (g *rules) once(question string, ask func() (bool, error)) (bool, error) {
	g.mu.Lock()
	yes := g.known[question]
	g.mu.Unlock()
	if yes {
		return true, nil
	}
	yes, err := ask()
	if err != nil || !yes {
		return false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.known) >= maxKnown {
		clear(g.known)
	}
	g.known[question] = true
	return true, nil
}

type user struct {
	Login string `json:"login"`
}

// ownPull says whether a pull request is one that the bot opened.
func (g *rules) ownPull(ctx context.Context, repo, n string) (bool, error) {
	return g.once("pull "+strings.ToLower(repo)+" "+n, func() (bool, error) {
		var issue struct {
			User user            `json:"user"`
			Pull *map[string]any `json:"pull_request"` // an issue has none
		}
		err := g.ask(ctx, "/repos/"+repo+"/issues/"+n, &issue)
		return issue.Pull != nil && strings.EqualFold(issue.User.Login, g.Bot), err
	})
}

// ownComment says whether a comment is one that the bot wrote.
func (g *rules) ownComment(ctx context.Context, repo, id string) (bool, error) {
	return g.once("comment "+strings.ToLower(repo)+" "+id, func() (bool, error) {
		var comment struct {
			User user `json:"user"`
		}
		err := g.ask(ctx, "/repos/"+repo+"/issues/comments/"+id, &comment)
		return strings.EqualFold(comment.User.Login, g.Bot), err
	})
}

func (g *rules) public(ctx context.Context, repo string) (bool, error) {
	return g.once("public "+strings.ToLower(repo), func() (bool, error) {
		var one struct {
			Private *bool `json:"private"`
		}
		err := g.ask(ctx, "/repos/"+repo, &one)
		return one.Private != nil && !*one.Private, err
	})
}
