package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/gitpush"
)

// This is the other account that a sandbox can work with: its owner's own, on private repos of that account, with branches in
// the repos themselves. GitHub does not tell the agent from its owner there, and refuses only what the token has no right to:
// the rest is refused here (docs/plan.md, "My own account").

// guarded is the folder that decides what GitHub runs. No push changes it.
const guarded = ".github"

const (
	maxTips = 10        // branches that one push makes or moves: each is asked about
	maxPack = 512 << 20 // bytes of a push once unpacked. It was unpacked before, under the limit of the forbidden values
)

var fine = regexp.MustCompile(`^github_pat_[A-Za-z0-9_]{50,250}$`)

// checkOwn is Check for the owner's own account.
func checkOwn(ctx context.Context, client *http.Client, token string, want Want) (*Identity, error) {
	if !fine.MatchString(token) {
		return nil, unfit("this is not a fine-grained token: a classic one writes to every repo of its account")
	}
	a := newAccount(client, token)
	var me struct {
		user
		ID int64 `json:"id"`
	}
	h, err := a.read(ctx, "/user", &me)
	if err != nil {
		return nil, err
	}
	if me.Login == "" || me.ID <= 0 {
		return nil, errors.New("GitHub does not say whose token this is")
	}
	expires, err := expiry(h.Get("Github-Authentication-Token-Expiration"))
	if err != nil {
		return nil, err
	}
	for _, name := range want.Repos {
		if _, err := a.repo(ctx, name, false); err != nil {
			return nil, err
		}
	}
	repos, err := a.ownRepos(ctx, me.Login, want)
	if err != nil {
		return nil, err
	}
	for _, r := range repos {
		if err := a.tooMuch(ctx, r.Name); err != nil {
			return nil, err
		}
	}
	return &Identity{Tokens: []string{token}, InUse: token, Expires: expires, Bot: me.Login, ID: me.ID, Upstreams: repos, Forks: repos, Private: true, Own: true}, nil
}

// ownRepos gives the repos of the config, which must be private ones of this account, and the only private ones that the token
// sees.
func (a *account) ownRepos(ctx context.Context, login string, want Want) ([]Repo, error) {
	all, err := a.all(ctx, "/user/repos")
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		if !r.public() && !slices.ContainsFunc(want.Upstreams, func(up string) bool { return strings.EqualFold(up, r.Name) }) {
			return nil, unfit("this token sees a private repo that is no upstream of the config, %s", r.Name)
		}
	}
	repos := make([]Repo, 0, len(want.Upstreams))
	for _, name := range want.Upstreams {
		r, err := a.repo(ctx, name, true)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(r.Owner.Login, login) || r.Owner.Type != "User" {
			return nil, fmt.Errorf("identities.github: %s is not a repo of the account of this token, %s: with account: own, only those", r.Name, login)
		}
		repos = append(repos, Repo{r.Name, r.ID})
	}
	return repos, nil
}

// rights are what the token must not have, each with a read that GitHub refuses without it.
var rights = []struct{ name, read string }{
	{"Secrets", "/actions/secrets"}, {"Actions", "/actions/runs"}, {"Administration", "/actions/permissions"}, {"Webhooks", "/hooks"}, {"Administration", "/keys"},
}

// tooMuch refuses a token that has more rights on a repo than a sandbox needs. GitHub does not list them, so each is tried.
func (a *account) tooMuch(ctx context.Context, repo string) error {
	refused := func(right string, err error) error {
		var status *statusError
		switch {
		case err == nil:
			return unfit("this token has the right %q on %s: give it Contents, Issues and Pull requests alone", right, repo)
		case errors.As(err, &status) && status.status == http.StatusForbidden && status.noRight: // it also says 403 to who asks too often
			return nil
		case errors.As(err, &status) && status.status == http.StatusConflict:
			return fmt.Errorf("%s is empty: make its first commit yourself", repo)
		}
		return err
	}
	for _, r := range rights {
		var said any
		_, err := a.read(ctx, "/repos/"+repo+r.read+"?per_page=1", &said)
		if err := refused(r.name, err); err != nil {
			return err
		}
	}
	// Where the token has the right, this leaves a folder that no commit holds, and that nothing shows.
	err := a.write(ctx, http.MethodPost, "/repos/"+repo+"/git/trees", `{"tree":[{"path":".github/workflows/keyless-agent-vm.yml","mode":"100644","type":"blob","content":"on: workflow_dispatch\n"}]}`, http.StatusCreated)
	return refused("Workflows", err)
}

// Target is where the pull requests of a sandbox go in a repo.
type Target struct {
	Repo      string
	Into      []string // the branches
	Workflows []string // the ones that hold any, and the repo's default branch, where a comment starts them
}

// Targets gives those of the repos of an owner's own account. The branches of the config must be there: a name with a mistake
// would refuse all that the agent does.
func (i *Identity) Targets(ctx context.Context, client *http.Client, want Want) ([]Target, error) {
	a := newAccount(client, i.Token())
	all := make([]Target, 0, len(i.Upstreams))
	for _, r := range i.Upstreams {
		var whole struct {
			Main string `json:"default_branch"`
		}
		if _, err := a.read(ctx, "/repos/"+r.Name, &whole); err != nil {
			return nil, err
		}
		if whole.Main == "" {
			return nil, fmt.Errorf("GitHub does not say which branch of %s is the default one", r.Name)
		}
		one := Target{Repo: r.Name, Into: listed(want.Bases, r.Name)}
		for _, name := range one.Into {
			var there struct {
				Name string `json:"name"`
			}
			if _, err := a.read(ctx, "/repos/"+r.Name+"/branches/"+url.PathEscape(name), &there); err != nil || there.Name != name {
				return nil, errors.Join(fmt.Errorf("identities.github.bases: %s has no branch %s, or GitHub does not say", r.Name, name), err)
			}
		}
		look := one.Into
		if len(one.Into) == 0 {
			one.Into = []string{whole.Main}
		}
		if !slices.Contains(look, whole.Main) {
			look = append([]string{whole.Main}, look...)
		}
		for _, name := range look {
			var files []struct{}
			_, err := a.read(ctx, "/repos/"+r.Name+"/contents/.github/workflows?ref="+url.QueryEscape(name), &files)
			var status *statusError
			switch {
			case errors.As(err, &status) && status.status == http.StatusNotFound:
			case err != nil:
				return nil, err
			case len(files) > 0:
				one.Workflows = append(one.Workflows, name)
			}
		}
		all = append(all, one)
	}
	return all, nil
}

// listed gives the branches that the config names for a repo, or none.
func listed(bases map[string][]string, repo string) []string {
	for name, branches := range bases {
		if strings.EqualFold(name, repo) {
			return branches
		}
	}
	return nil
}

// aim is what a push asks for, which only GitHub can say more of.
type aim struct {
	repo   string
	to     []gitpush.Command
	tips   []gitpush.Tip
	opened *opened // or the pull request to open
	alone  bool    // it has the turn of rules.writes
}

// opened is a pull request that is asked for, from a branch of the sandbox.
type opened struct{ head, base string }

type aimKey struct{}

// aimOf reads what lastOwnPush asks about.
func aimOf(repo string, p *gitpush.Push) (*aim, error) {
	if len(p.Commands) > maxTips {
		return nil, fmt.Errorf("this sandbox pushes %d branches at most at a time", maxTips)
	}
	a := &aim{repo: repo, to: p.Commands}
	var err error
	a.tips, err = p.Tips(maxPack, guarded)
	return a, err
}

// leftFor is how long a request keeps its turn once its sender left it: GitHub can still be doing what it asked.
const leftFor = 30 * time.Second

// waitAlone has a push, or the opening of a pull request, wait for the end of the one before: GitHub would answer the questions
// of each as if the other was not on its way, and the sandbox chooses when it sends them.
func (g *rules) waitAlone(ctx context.Context) error {
	a, _ := ctx.Value(aimKey{}).(*aim)
	if a == nil {
		return errors.New("this request was not read")
	}
	select {
	case g.writes <- struct{}{}:
		a.alone = true
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ended gives the turn to the next one.
func (g *rules) ended(r *http.Request) {
	a, _ := r.Context().Value(aimKey{}).(*aim)
	if a == nil || !a.alone {
		return
	}
	a.alone = false
	if r.Context().Err() != nil {
		time.AfterFunc(g.leftFor, func() { <-g.writes })
		return
	}
	<-g.writes
}

// lastOwnPush refuses a push to a branch whose pull request is ready, and one that changes what GitHub runs.
func (g *rules) lastOwnPush(ctx context.Context) error {
	a := ctx.Value(aimKey{}).(*aim) // waitAlone looked
	var bases []string
	its, theirs := map[string][]string{}, map[string][]string{} // the guarded folder of each last commit, and of each base
	if len(a.tips) > 0 {
		var err error
		if bases, err = g.bases(ctx, a.repo); err != nil {
			return err
		}
		for _, base := range bases {
			if theirs[base], err = g.folderAt(ctx, a.repo, base); err != nil {
				return err
			}
		}
	}
	for _, tip := range a.tips {
		its[tip.Commit] = tip.Entries
		if !tip.Read {
			var err error
			if its[tip.Commit], err = g.folderOf(ctx, a.repo, tip); err != nil {
				return err
			}
		}
	}
	for _, c := range a.to { // at the end: what GitHub says of a pull request is true for a moment only
		into, err := g.drafts(ctx, a.repo, strings.TrimPrefix(c.Ref, "refs/heads/"))
		if err != nil {
			return err
		}
		if c.New == gitpush.None {
			continue
		}
		same := func(base string) bool {
			folder, ok := theirs[base]
			return ok && slices.Equal(its[c.New], folder)
		}
		switch {
		case len(into) == 0 && !slices.ContainsFunc(bases, same):
			return errFolder(strings.Join(bases, " or "))
		case len(into) > 0:
			for _, base := range into {
				if _, ok := theirs[base]; !ok {
					return fmt.Errorf("the pull request of this branch goes into %q, and those of this sandbox go into %s only: ask me", base, strings.Join(bases, " or "))
				}
				if !same(base) {
					return errFolder(base)
				}
			}
		}
	}
	return nil
}

func errFolder(base string) error {
	return fmt.Errorf("the last commit of a branch must have the %s folder of %s as it is now: only my own session changes it. If %s changed since, merge it into the branch, then push again", guarded, base, base)
}

// aimPull keeps what a pull request asks for, for lastOwnPull.
func (g *rules) aimPull(r *http.Request, repo, head, base string) {
	if _, name, ok := strings.Cut(head, ":"); ok {
		head = name
	}
	*r = *r.WithContext(context.WithValue(r.Context(), aimKey{}, &aim{repo: repo, opened: &opened{head, base}}))
}

// lastOwnPull refuses a pull request into a branch that the config does not name, and one that would change what GitHub runs
// there: that branch can have changed since the push, and a push does not say where its branch goes.
func (g *rules) lastOwnPull(ctx context.Context) error {
	a := ctx.Value(aimKey{}).(*aim) // waitAlone looked
	bases, err := g.bases(ctx, a.repo)
	if err != nil {
		return err
	}
	if !slices.Contains(bases, a.opened.base) {
		return fmt.Errorf("on this repo, this sandbox opens pull requests into %s only, by its name alone: ask me for another branch", strings.Join(bases, " or "))
	}
	theirs, err := g.folderAt(ctx, a.repo, a.opened.base)
	if err != nil {
		return err
	}
	its, err := g.folderAt(ctx, a.repo, a.opened.head)
	if err != nil {
		return err
	}
	if !slices.Equal(its, theirs) {
		return errFolder(a.opened.base)
	}
	return nil
}

// drafts gives the branches that the open pull requests of a branch go into, and refuses one that is not a draft: its owner
// marked it ready, and merges what they read.
func (g *rules) drafts(ctx context.Context, repo, name string) (into []string, err error) {
	var pulls []struct {
		Draft *bool `json:"draft"`
		Base  struct {
			Ref string `json:"ref"`
		} `json:"base"`
	}
	if err := g.ask(ctx, "/repos/"+repo+"/pulls?state=open&per_page="+strconv.Itoa(perPage)+"&head="+url.QueryEscape(g.Bot+":"+name), &pulls); err != nil {
		return nil, err
	}
	if len(pulls) == perPage { // there can be more
		return nil, errors.New("too many pull requests are open from this branch to look at each")
	}
	for _, p := range pulls {
		if p.Draft == nil || !*p.Draft {
			return nil, errors.New("the pull request of this branch is ready, so it does not change any more: ask me to turn it back into a draft")
		}
		into = append(into, p.Base.Ref)
	}
	return into, nil
}

// bases gives the branches of a repo that pull requests go into: those of the config, or its default branch.
func (g *rules) bases(ctx context.Context, repo string) ([]string, error) {
	if all := listed(g.Bases, repo); len(all) > 0 {
		return all, nil
	}
	var whole struct {
		Main string `json:"default_branch"`
	}
	if err := g.ask(ctx, "/repos/"+repo, &whole); err != nil {
		return nil, err
	}
	if !ownBase(whole.Main) {
		return nil, errors.New("the main branch of this repo has a name that this version does not read")
	}
	return []string{whole.Main}, nil
}

// folderAt gives what a branch has now under the guarded name.
func (g *rules) folderAt(ctx context.Context, repo, name string) ([]string, error) {
	var last struct {
		Name   string `json:"name"`
		Commit struct {
			Commit struct {
				Tree struct {
					ID string `json:"sha"`
				} `json:"tree"`
			} `json:"commit"`
		} `json:"commit"`
	}
	if err := g.ask(ctx, "/repos/"+repo+"/branches/"+url.PathEscape(name), &last); err != nil {
		return nil, err
	}
	if last.Name != name {
		return nil, errors.New("GitHub answers for another branch")
	}
	return g.entries(ctx, repo, last.Commit.Commit.Tree.ID)
}

// folderOf asks GitHub for what a push does not hold, since the server has it.
func (g *rules) folderOf(ctx context.Context, repo string, tip gitpush.Tip) ([]string, error) {
	root := tip.Tree
	if root == "" {
		var one struct {
			ID   string `json:"sha"`
			Tree struct {
				ID string `json:"sha"`
			} `json:"tree"`
		}
		if err := g.ask(ctx, "/repos/"+repo+"/git/commits/"+tip.Commit, &one); err != nil {
			return nil, err
		}
		if one.ID != tip.Commit {
			return nil, errors.New("GitHub answers for another commit")
		}
		root = one.Tree.ID
	}
	return g.entries(ctx, repo, root)
}

var object = regexp.MustCompile(`^[0-9a-f]{40}$`)

// entries gives what a root folder has under the guarded name, written as gitpush does.
func (g *rules) entries(ctx context.Context, repo, root string) ([]string, error) {
	if !object.MatchString(root) {
		return nil, errors.New("GitHub does not name this folder in a way that this version reads")
	}
	var folder struct {
		ID   string `json:"sha"`
		Cut  *bool  `json:"truncated"`
		Tree []struct {
			Path string `json:"path"`
			Mode string `json:"mode"`
			ID   string `json:"sha"`
		} `json:"tree"`
	}
	if err := g.ask(ctx, "/repos/"+repo+"/git/trees/"+root, &folder); err != nil {
		return nil, err
	}
	if folder.ID != root || folder.Cut == nil || *folder.Cut {
		return nil, errors.New("GitHub does not give this folder whole")
	}
	var found []string
	for _, one := range folder.Tree {
		if strings.EqualFold(one.Path, guarded) {
			found = append(found, gitpush.Entry(one.Mode, one.Path, one.ID))
		}
	}
	return found, nil
}

// aState is what the log says of an edit that closes or opens an issue again, and what has editable look at it.
const aState = "the state of an issue"

// editable refuses to change a pull request that is ready, whose text can end in the commit of its merge, and to close or open
// again any of them: closed, one that is ready would let its branch change.
func (g *rules) editable(ctx context.Context, repo, n, asks string) error {
	var issue struct {
		Number int64           `json:"number"`
		Draft  *bool           `json:"draft"`
		Pull   *map[string]any `json:"pull_request"`
	}
	if err := g.ask(ctx, "/repos/"+repo+"/issues/"+n, &issue); err != nil {
		return err
	}
	switch {
	case strconv.FormatInt(issue.Number, 10) != n:
		return errors.New("GitHub answers for another issue")
	case issue.Pull == nil:
		return nil
	case asks == aState:
		return errors.New("this sandbox closes and opens again issues only, not pull requests: ask me")
	case issue.Draft == nil || !*issue.Draft:
		return errors.New("this pull request is ready, so its text does not change any more: ask me to turn it back into a draft")
	}
	return nil
}

// ownBase says whether a pull request can go into a branch: not into one of a sandbox, which could delete it. GitHub would then
// close the pull request, and its branch could change after it was ready.
func ownBase(name string) bool {
	return branch.MatchString(name) && !ofSandbox.MatchString(name)
}

// ofSandbox finds one however its name starts, since git reads heads/x and refs/heads/x as x.
var ofSandbox = regexp.MustCompile(`(?i)(^|/)bot/|^refs/`)

var errBase = errors.New("this sandbox opens pull requests into the repo's own branches only, such as main, by its name alone, and not into those of a sandbox")

// TokenPage is where an owner makes the token, filled in but for the repos, which GitHub has no way to fill.
func (w Want) TokenPage(name string, days int) string {
	if !w.Own {
		return "https://" + webHost + "/settings/tokens/new?description=" + url.QueryEscape(name) + "&scopes=" + w.Scope()
	}
	owner := ""
	if len(w.Upstreams) > 0 {
		owner, _, _ = strings.Cut(w.Upstreams[0], "/")
	}
	return "https://" + webHost + "/settings/personal-access-tokens/new?name=" + url.QueryEscape(name[:min(len(name), 40)]) + "&target_name=" + url.QueryEscape(owner) +
		"&expires_in=" + strconv.Itoa(days) + "&contents=write&issues=write&pull_requests=write"
}

// Page is where the tokens that are held are revoked. Their form says it, since one that was refused can be of the other kind.
func (i *Identity) Page() string {
	own, classic := "https://"+webHost+"/settings/personal-access-tokens", "https://"+webHost+"/settings/tokens"
	switch {
	case !slices.ContainsFunc(i.Tokens, fine.MatchString):
		return classic
	case slices.ContainsFunc(i.Tokens, func(token string) bool { return !fine.MatchString(token) }):
		return classic + " and " + own
	}
	return own
}

// againOwn is what is looked at again while a sandbox runs: a repo can be made public, or be given to another account.
func (i *Identity) againOwn(client *http.Client, want Want) func(context.Context) error {
	return func(ctx context.Context) error {
		if !i.Expires.IsZero() && time.Now().After(i.Expires) {
			return ErrRefused
		}
		_, err := newAccount(client, i.Token()).ownRepos(ctx, i.Bot, want)
		return err
	}
}
