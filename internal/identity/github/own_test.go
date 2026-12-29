package github

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

var fineToken = "github" + "_pat_" + strings.Repeat("aB3_", 20) // in parts, or it would look like a leak

const (
	ownRepo = "/repos/Me/App"
	treeAt  = "/git/trees"
	often   = 1403 // a 403 for who asks too often
)

// ownHub is GitHub for a token of a sandbox's owner, for one private repo. Status 0 is what the answers say.
type ownHub struct {
	answers map[string]string
	status  map[string]int
	expires string
	wrote   []string
}

func (h *ownHub) RoundTrip(r *http.Request) (*http.Response, error) {
	path := r.URL.RequestURI()
	key := path
	if r.Method != http.MethodGet {
		key = r.Method + " " + path
		h.wrote = append(h.wrote, key)
	}
	status, text := http.StatusOK, h.answers[key]
	switch {
	case r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer "+fineToken:
		status = http.StatusUnauthorized
	case h.status[key] != 0:
		status = h.status[key]
	case text == "":
		status = http.StatusNotFound
	}
	if status == http.StatusForbidden {
		text = `{"message":"Resource not accessible by personal access token"}`
	}
	if status == often {
		status, text = http.StatusForbidden, `{"message":"You have exceeded a secondary rate limit"}`
	}
	a := &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text)), Request: r}
	if h.expires != "" {
		a.Header.Set("github-authentication-token-expiration", h.expires)
	}
	return a, nil
}

func owned() *ownHub {
	app := `{"full_name":"me/app","node_id":"R_app","private":true,"owner":{"login":"Me","type":"User"}}`
	h := &ownHub{expires: "2027-01-02 15:43:53 UTC", answers: map[string]string{
		"/user": `{"login":"Me","id":7}`, mine: "[" + app + `,{"full_name":"me/site","node_id":"R_site","private":false,"owner":{"login":"Me","type":"User"}}]`,
		ownRepo: app, "/repos/owner/other": `{"full_name":"owner/other","node_id":"R_other","private":false}`,
	}, status: map[string]int{"POST /repos/me/app" + treeAt: 403}}
	for _, r := range rights {
		h.status["/repos/me/app"+r.read+"?per_page=1"] = 403
	}
	return h
}

var ownWant = Want{Repos: []string{"owner/other"}, Upstreams: []string{"Me/App"}, Private: true, Own: true}

func TestCheckOwn(t *testing.T) {
	try := func(h *ownHub, token string) (*Identity, error) {
		return Check(t.Context(), &http.Client{Transport: h}, token, ownWant)
	}
	i, err := try(owned(), fineToken)
	app := []Repo{{"me/app", "R_app"}}
	if err != nil || !i.Own || !i.Private || i.Bot != "Me" || i.ID != 7 || !slices.Equal(i.Upstreams, app) || !slices.Equal(i.Forks, app) || i.Expires.Year() != 2027 {
		t.Fatalf("%+v %v", i, err)
	}
	set := func(path, from, to string) func(*ownHub) {
		return func(h *ownHub) {
			if !strings.Contains(h.answers[path], from) {
				t.Errorf("%s has no %s", path, from)
			}
			h.answers[path] = strings.Replace(h.answers[path], from, to, 1)
		}
	}
	cases := map[string]struct {
		change func(*ownHub)
		unfit  bool
		says   string
	}{
		"no end":                  {func(h *ownHub) { h.expires = "" }, true, "never expires"},
		"another private repo":    {set(mine, "]", `,{"full_name":"me/secret","node_id":"R_s","private":true,"owner":{"login":"Me"}}]`), true, "me/secret"},
		"one that may be private": {set(mine, "]", `,{"full_name":"me/odd","node_id":"R_s","owner":{"login":"Me"}}]`), true, "me/odd"},
		"a public repo":           {set(ownRepo, `"private":true`, `"private":false`), false, "as a private repo"},
		"a repo of another":       {set(ownRepo, `"login":"Me"`, `"login":"you"`), false, "not a repo of the account"},
		"one of an organization":  {set(ownRepo, `"User"`, `"Organization"`), false, "not a repo of the account"},
		"a repo that moved":       {func(h *ownHub) { h.status[ownRepo] = 301 }, false, "another name"},
		"a private repo to read":  {set("/repos/owner/other", `false`, `true`), false, "as a public repo"},
		"no account":              {set("/user", `"Me"`, `""`), false, "whose token"},
		"the right on workflows":  {func(h *ownHub) { h.status["POST /repos/me/app"+treeAt] = 201 }, true, `"Workflows"`},
		"asked too often":         {func(h *ownHub) { h.status["POST /repos/me/app"+treeAt] = often }, false, "403"},
		"an empty repo":           {func(h *ownHub) { h.status["POST /repos/me/app"+treeAt] = 409 }, false, "is empty"},
		"workflows, no answer":    {func(h *ownHub) { h.status["POST /repos/me/app"+treeAt] = 502 }, false, "502"},
	}
	for _, r := range rights {
		at := "/repos/me/app" + r.read + "?per_page=1"
		cases["the right of "+r.read] = struct {
			change func(*ownHub)
			unfit  bool
			says   string
		}{func(h *ownHub) { h.status[at], h.answers[at] = 0, `{"total_count":0}` }, true, r.name}
		cases["no answer to "+r.read] = struct {
			change func(*ownHub)
			unfit  bool
			says   string
		}{func(h *ownHub) { h.status[at] = often }, false, "403"}
	}
	for name, c := range cases {
		h := owned()
		c.change(h)
		_, err := try(h, fineToken)
		var unfit *UnfitError
		if err == nil || !strings.Contains(err.Error(), c.says) || errors.As(err, &unfit) != c.unfit {
			t.Errorf("%s: %v", name, err)
		}
	}
	h := owned()
	if _, err := try(h, works); err == nil || !strings.Contains(err.Error(), "fine-grained") || len(h.wrote) != 0 {
		t.Errorf("a classic token: %v", err)
	}
	if _, err := Check(t.Context(), &http.Client{Transport: owned()}, fineToken, closed); err == nil {
		t.Error("a token of my own account passes for the bot's")
	}
}

// The token opens nothing with a config for the bot, nor the other way round.
func TestOwnAccess(t *testing.T) {
	i, err := Check(t.Context(), &http.Client{Transport: owned()}, fineToken, ownWant)
	if err != nil {
		t.Fatal(err)
	}
	botWant := ownWant
	botWant.Own = false
	if a := i.Access("bot/dev-a1/", botWant); a.Token() != "" {
		t.Error("the token is used as the bot's")
	}
	a := i.Access("bot/dev-a1/", ownWant)
	if a.Token() != fineToken || a.Again == nil || !a.Own {
		t.Errorf("%+v", a)
	}
	if err := i.Same(&Identity{ID: 7, Own: true}); err != nil {
		t.Error(err)
	}
	if err := i.Same(&Identity{ID: 7}); err == nil {
		t.Error("the bot's identity becomes an owner's")
	}
	h := owned()
	again := i.againOwn(&http.Client{Transport: h}, ownWant)
	i.Expires = time.Time{}
	if err := again(t.Context()); err != nil || len(h.wrote) > 0 {
		t.Errorf("%v, %q", err, h.wrote)
	}
	h.answers[ownRepo] = strings.Replace(h.answers[ownRepo], `"private":true`, `"private":false`, 1)
	if err := again(t.Context()); err == nil {
		t.Error("a repo made public goes unseen")
	}
	i.Expires = time.Now().Add(-time.Minute)
	if err := again(t.Context()); !errors.Is(err, ErrRefused) {
		t.Errorf("a token that ended: %v", err)
	}
	wrong := *a
	wrong.Private = false
	if _, err := wrong.Rules(); err == nil {
		t.Error("an owner's account on public repos")
	}
	wrong = *a
	wrong.Forks = []Repo{{"Me/else", "R_else"}}
	if _, err := wrong.Rules(); err == nil {
		t.Error("a push to a repo that is no upstream")
	}
}

func ownRules(t testing.TB, h *ownHub) map[string]*proxy.Rule {
	t.Helper()
	app := []Repo{{"me/app", "R_app"}}
	a := Access{Bot: "Me", Token: func() string { return fineToken }, Branches: "bot/dev-a1/", Repos: []string{"owner/other"}, Upstreams: app, Forks: app,
		Private: true, Own: true, Client: &http.Client{Transport: h}}
	all, err := a.Rules()
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestOwnWrites(t *testing.T) {
	const repo = api + "/repos/me/app"
	mutation := func(name, input string) string {
		return `{"query":"mutation($i:X!){` + name + `(input:$i){clientMutationId}}","variables":{"i":{` + input + `}}}`
	}
	pull := `"repositoryId":"R_app","baseRefName":"main","title":"t",`
	for name, c := range map[string]struct {
		method, to, body string
		ok               bool
	}{
		"a draft":                         {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/x","base":"main","draft":true}`, true},
		"a draft, with the account":       {"POST", repo + "/pulls", `{"title":"t","head":"me:bot/dev-a1/x","base":"main","draft":true}`, true},
		"a pull request that is ready":    {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/x","base":"main","draft":false}`, false},
		"one that does not say":           {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/x","base":"main"}`, false},
		"a draft in words":                {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/x","base":"main","draft":"true"}`, false},
		"a draft and not":                 {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/x","base":"main","draft":true,"draft":false}`, false},
		"a branch of mine":                {"POST", repo + "/pulls", `{"title":"t","head":"work","base":"main","draft":true}`, false},
		"a branch of another account":     {"POST", repo + "/pulls", `{"title":"t","head":"you:bot/dev-a1/x","base":"main","draft":true}`, false},
		"into another of its branches":    {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/y","base":"bot/dev-a1/x","draft":true}`, false},
		"the same, by its whole name":     {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/y","base":"refs/heads/bot/dev-a1/x","draft":true}`, false},
		"the same, by half of it":         {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/y","base":"heads/Bot/dev-a1/x","draft":true}`, false},
		"into nothing":                    {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/y","draft":true}`, false},
		"into a branch of mine":           {"POST", repo + "/pulls", `{"title":"t","head":"bot/dev-a1/y","base":"next/robot/v2","draft":true}`, true},
		"GraphQL, into its own branch":    {"POST", api + "/graphql", mutation("createPullRequest", `"repositoryId":"R_app","baseRefName":"bot/dev-a1/x","title":"t","headRefName":"bot/dev-a1/y","draft":true`), false},
		"a ready pull request's text":     {"PATCH", repo + "/issues/4", `{"body":"b"}`, false},
		"one that does not say, its text": {"PATCH", repo + "/issues/5", `{"body":"b"}`, false},
		"another issue than asked":        {"PATCH", repo + "/issues/6", `{"body":"b"}`, false},
		"an issue made a pull request":    {"POST", repo + "/pulls", `{"issue":1,"head":"bot/dev-a1/x","base":"main","draft":true}`, false},
		"GraphQL, a draft":                {"POST", api + "/graphql", mutation("createPullRequest", pull+`"headRefName":"bot/dev-a1/x","draft":true`), true},
		"GraphQL, as gh does":             {"POST", api + "/graphql", mutation("createPullRequest", pull+`"headRefName":"bot/dev-a1/x","headRepositoryId":"R_app","draft":true`), true},
		"GraphQL, ready":                  {"POST", api + "/graphql", mutation("createPullRequest", pull+`"headRefName":"bot/dev-a1/x","draft":false`), false},
		"GraphQL, it does not say":        {"POST", api + "/graphql", mutation("createPullRequest", pull+`"headRefName":"bot/dev-a1/x"`), false},
		"GraphQL, a branch of mine":       {"POST", api + "/graphql", mutation("createPullRequest", pull+`"headRefName":"work","draft":true`), false},
		"GraphQL, marked ready":           {"POST", api + "/graphql", mutation("markPullRequestReadyForReview", `"pullRequestId":"PR_1"`), false},
		"GraphQL, a merge":                {"POST", api + "/graphql", mutation("mergePullRequest", `"pullRequestId":"PR_1"`), false},
		"GraphQL, a merge for later":      {"POST", api + "/graphql", mutation("enablePullRequestAutoMerge", `"pullRequestId":"PR_1"`), false},
		"GraphQL, a commit":               {"POST", api + "/graphql", mutation("createCommitOnBranch", `"expectedHeadOid":"1"`), false},
		"GraphQL, a branch":               {"POST", api + "/graphql", mutation("createRef", `"repositoryId":"R_app"`), false},
		"GraphQL, an issue":               {"POST", api + "/graphql", mutation("createIssue", `"repositoryId":"R_app"`), false},
		"an issue":                        {"POST", repo + "/issues", `{"title":"t","body":"b"}`, true},
		"an issue with a label":           {"POST", repo + "/issues", `{"title":"t","labels":["deploy"]}`, false},
		"an issue elsewhere":              {"POST", api + "/repos/me/site/issues", `{"title":"t"}`, false},
		"an issue on a repo that is read": {"POST", api + "/repos/owner/other/issues", `{"title":"t"}`, false},
		"its text":                        {"PATCH", repo + "/issues/1", `{"title":"t","body":"b"}`, true},
		"an issue closed":                 {"PATCH", repo + "/issues/1", `{"state":"closed","state_reason":"completed"}`, true},
		"its labels":                      {"PATCH", repo + "/issues/1", `{"labels":[]}`, false},
		"a pull request's text":           {"PATCH", repo + "/issues/2", `{"body":"b"}`, true},
		"a pull request closed":           {"PATCH", repo + "/issues/2", `{"state":"closed"}`, false},
		"a pull request opened again":     {"PATCH", repo + "/issues/2", `{"state":"open","title":"t"}`, false},
		"the same, by its reason":         {"PATCH", repo + "/issues/2", `{"state_reason":"reopened"}`, false},
		"the state of nobody knows what":  {"PATCH", repo + "/issues/3", `{"state":"open"}`, false},
		"the state in another case":       {"PATCH", repo + "/issues/2", `{"State":"closed"}`, false},
		"a comment on my issue":           {"POST", repo + "/issues/1/comments", `{"body":"b"}`, true},
		"a comment elsewhere":             {"POST", api + "/repos/me/site/issues/1/comments", `{"body":"b"}`, false},
		"a comment edited":                {"PATCH", repo + "/issues/comments/5", `{"body":"b"}`, true},
		"a comment deleted":               {"DELETE", repo + "/issues/comments/5", ``, false},
		"a pull request by its own path":  {"PATCH", repo + "/pulls/2", `{"state":"closed"}`, false},
		"its base":                        {"PATCH", repo + "/pulls/2", `{"base":"x"}`, false},
		"a merge":                         {"PUT", repo + "/pulls/2/merge", `{}`, false},
		"a merge of branches":             {"POST", repo + "/merges", `{"base":"main","head":"x"}`, false},
		"a review":                        {"POST", repo + "/pulls/2/reviews", `{"event":"APPROVE"}`, false},
		"a branch, by the API":            {"POST", repo + "/git/refs", `{"ref":"refs/heads/bot/dev-a1/x"}`, false},
		"a file, by the API":              {"PUT", repo + "/contents/a", `{}`, false},
		"a folder, by the API":            {"POST", repo + treeAt, `{}`, false},
		"a release":                       {"POST", repo + "/releases", `{"tag_name":"v1"}`, false},
		"a label":                         {"POST", repo + "/issues/1/labels", `{"labels":["x"]}`, false},
		"a dispatch":                      {"POST", repo + "/dispatches", `{"event_type":"x"}`, false},
		"a workflow started":              {"POST", repo + "/actions/workflows/1/dispatches", `{"ref":"main"}`, false},
		"the repo's settings":             {"PATCH", repo, `{"private":false}`, false},
		"the repo's end":                  {"DELETE", repo, ``, false},
	} {
		h := owned()
		h.answers["/repos/me/app/issues/1"] = `{"number":1,"user":{"login":"Me"}}`
		h.answers["/repos/me/app/issues/2"] = `{"number":2,"user":{"login":"Me"},"draft":true,"pull_request":{"url":"x"}}`
		h.answers["/repos/me/app/issues/4"] = `{"number":4,"user":{"login":"Me"},"draft":false,"pull_request":{"url":"x"}}`
		h.answers["/repos/me/app/issues/5"] = `{"number":5,"user":{"login":"Me"},"pull_request":{"url":"x"}}`
		h.answers["/repos/me/app/issues/6"] = `{"number":1,"user":{"login":"Me"}}`
		r, _, err := ask(t, ownRules(t, h), c.method, c.to, c.body)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil && r.Header.Get("Authorization") != "Bearer "+fineToken {
			t.Errorf("%s leaves without the token", name)
		}
	}
	// None of it is open to the bot.
	rules, _ := rulesOf(t)
	for _, c := range [][3]string{{"POST", api + "/repos/owner/project/issues", `{"title":"t"}`}, {"PATCH", api + "/repos/owner/project/issues/1", `{"title":"t"}`}} {
		if _, _, err := ask(t, rules, c[0], c[1], c[2]); err == nil {
			t.Errorf("the bot: %v", c)
		}
	}
}

// work is a repo of mine with a workflow, and what pushes from it look like.
type work struct {
	t   *testing.T
	dir string
}

func (w work) git(args ...string) string {
	w.t.Helper()
	c := exec.CommandContext(w.t.Context(), "git", args...) //nolint:gosec // the tests' own arguments
	c.Dir = w.dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
	out, err := c.Output()
	if err != nil {
		w.t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func (w work) commit(files map[string]string) string {
	w.t.Helper()
	for name, content := range files {
		path := filepath.Join(w.dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			w.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
	w.git("-c", "core.autocrlf=false", "add", "-A")
	w.git("commit", "-q", "--allow-empty", "-m", "a commit")
	return w.git("rev-parse", "HEAD")
}

// push is the body of a push of commits, one to each branch, to a server that has some already.
func (w work) push(has []string, to map[string]string) string {
	w.t.Helper()
	const none = "0000000000000000000000000000000000000000"
	head, asked, adds := "", "", false
	for _, name := range slices.Sorted(keys(to)) {
		text := none + " " + to[name] + " refs/heads/" + name
		if to[name] == none {
			text = strings.Repeat("1", 40) + text[40:]
		} else {
			asked, adds = asked+to[name]+"\n", true
		}
		if head == "" {
			text += "\x00report-status"
		}
		head += fmt.Sprintf("%04x%s", len(text)+4, text)
	}
	if !adds {
		return head + "0000"
	}
	for _, one := range has {
		asked += "^" + one + "\n"
	}
	c := exec.CommandContext(w.t.Context(), "git", "pack-objects", "--revs", "--stdout", "-q", "--delta-base-offset")
	c.Dir, c.Stdin = w.dir, strings.NewReader(asked)
	pack, err := c.Output()
	if err != nil {
		w.t.Fatal(err)
	}
	return head + "0000" + string(pack)
}

func keys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// serve has GitHub answer for the commits that it has, and for its main branch.
func (w work) serve(h *ownHub, main string, has ...string) {
	const at = "/repos/me/app"
	h.answers[at] = strings.Replace(h.answers[ownRepo], "{", `{"default_branch":"main",`, 1)
	root := func(commit string) string { return w.git("rev-parse", commit+"^{tree}") }
	h.answers[at+"/branches/main"] = `{"name":"main","commit":{"sha":"` + main + `","commit":{"tree":{"sha":"` + root(main) + `"}}}}`
	for _, one := range append(has, main) {
		h.answers[at+"/git/commits/"+one] = `{"sha":"` + one + `","tree":{"sha":"` + root(one) + `"}}`
		var all []string
		for line := range strings.Lines(w.git("ls-tree", root(one))) {
			f := strings.Fields(line)
			all = append(all, `{"path":"`+f[3]+`","mode":"`+f[0]+`","type":"`+f[1]+`","sha":"`+f[2]+`"}`)
		}
		h.answers[at+treeAt+"/"+root(one)] = `{"sha":"` + root(one) + `","truncated":false,"tree":[` + strings.Join(all, ",") + `]}`
	}
}

const pullsOf = "/repos/me/app/pulls?state=open&per_page=100&head=Me%3Abot%2Fdev-a1%2F"

func TestOwnPush(t *testing.T) {
	const none = "0000000000000000000000000000000000000000"
	w := work{t, t.TempDir()}
	w.git("init", "-q", "-b", "main")
	old := w.commit(map[string]string{".github/workflows/ci.yml": "on: push", "a": "1"})
	main := w.commit(map[string]string{".github/workflows/ci.yml": "on: workflow_dispatch"})
	good := w.commit(map[string]string{"a": "2"})
	bad := w.commit(map[string]string{".github/CODEOWNERS": "* @me"})
	w.git("rm", "-q", "-r", ".github/CODEOWNERS")
	hidden := w.commit(nil)
	w.git("checkout", "-q", old)
	behind := w.commit(map[string]string{"b": "1"})
	w.git("merge", "-q", "-m", "main", main)
	merged := w.git("rev-parse", "HEAD")
	back := w.git("commit-tree", "-p", main, "-p", behind, "-m", "back", behind+"^{tree}")
	w.git("checkout", "-q", main)
	same := w.commit(nil)

	const x = "bot/dev-a1/x"
	server := []string{old, main}
	send := func(h *ownHub, body string) error {
		t.Helper()
		_, _, err := ask(t, ownRules(t, h), "POST", "https://github.com/me/app.git/git-receive-pack", body, "Content-Type", "application/x-git-receive-pack-request")
		return err
	}
	fresh := func() *ownHub {
		h := owned()
		w.serve(h, main, old, bad)
		h.answers[pullsOf+"x"], h.answers[pullsOf+"y"] = "[]", "[]"
		return h
	}
	for name, c := range map[string]struct {
		has  []string
		to   map[string]string
		says string
	}{
		"a change of the code":                {server, map[string]string{x: good}, ""},
		"CODEOWNERS":                          {server, map[string]string{x: bad}, ".github folder"},
		"a change taken away after":           {server, map[string]string{x: hidden}, ""},
		"then a branch on the one in between": {[]string{old, main, bad}, map[string]string{x: bad}, ".github folder"},
		"a branch from before main's change":  {server, map[string]string{x: behind}, ".github folder"},
		"main merged into it":                 {server, map[string]string{x: merged}, ""},
		"main merged, and its change undone":  {server, map[string]string{x: back}, ".github folder"},
		"an old commit, as it is":             {server, map[string]string{x: old}, ".github folder"},
		"main, as it is":                      {server, map[string]string{x: main}, ""},
		"a commit that changes nothing":       {server, map[string]string{x: same}, ""},
		"a good one and a bad one":            {server, map[string]string{x: good, "bot/dev-a1/y": bad}, ".github folder"},
		"a branch that goes":                  {server, map[string]string{x: none}, ""},
		"main itself":                         {server, map[string]string{"main": good}, "pushes only branches"},
		"a branch of mine":                    {server, map[string]string{"work": good}, "pushes only branches"},
	} {
		err := send(fresh(), w.push(c.has, c.to))
		if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// What GitHub says of the branch's pull requests, and what it does not say.
	push, deletion := w.push(server, map[string]string{x: good}), w.push(server, map[string]string{x: none})
	many := "[" + strings.Repeat(`{"draft":true},`, 99) + `{"draft":true}]`
	for name, c := range map[string]struct {
		pulls string
		ok    bool
	}{
		"a draft": {`[{"draft":true}]`, true}, "one that is ready": {`[{"draft":false}]`, false}, "a draft, then one that is ready": {`[{"draft":true},{"draft":false}]`, false},
		"one that does not say": {`[{}]`, false}, "too many": {many, false}, "no answer": {"", false}, "no list": {`{"message":"x"}`, false},
	} {
		for what, body := range map[string]string{"a push": push, "a deletion": deletion} {
			h := fresh()
			h.answers[pullsOf+"x"] = c.pulls
			if err := send(h, body); (err == nil) != c.ok {
				t.Errorf("%s, %s: %v", name, what, err)
			}
		}
	}
	const at = "/repos/me/app"
	root := w.git("rev-parse", main+"^{tree}")
	for name, change := range map[string]func(*ownHub){
		"no repo":             func(h *ownHub) { delete(h.answers, at) },
		"no main branch":      func(h *ownHub) { delete(h.answers, at+"/branches/main") },
		"a main with no name": func(h *ownHub) { h.answers[at] = `{"private":true}` },
		"another branch": func(h *ownHub) {
			h.answers[at+"/branches/main"] = strings.Replace(h.answers[at+"/branches/main"], `"main"`, `"dev"`, 1)
		},
		"no folder": func(h *ownHub) { delete(h.answers, at+treeAt+"/"+root) },
		"a folder that is cut": func(h *ownHub) {
			h.answers[at+treeAt+"/"+root] = strings.Replace(h.answers[at+treeAt+"/"+root], "false", "true", 1)
		},
		"it does not say": func(h *ownHub) {
			h.answers[at+treeAt+"/"+root] = strings.Replace(h.answers[at+treeAt+"/"+root], `"truncated":false,`, "", 1)
		},
		"another folder": func(h *ownHub) {
			h.answers[at+treeAt+"/"+root] = strings.Replace(h.answers[at+treeAt+"/"+root], root, old, 1)
		},
		"a folder with no name": func(h *ownHub) { h.answers[at+"/branches/main"] = `{"name":"main","commit":{}}` },
	} {
		h := fresh()
		change(h)
		if err := send(h, push); err == nil {
			t.Errorf("%s: it passes", name)
		}
	}
	h := fresh()
	h.answers[at+"/git/commits/"+main] = strings.Replace(h.answers[at+"/git/commits/"+main], main, old, 1)
	if err := send(h, w.push(server, map[string]string{x: main})); err == nil {
		t.Error("GitHub answers for another commit, and it passes")
	}
	lots := map[string]string{}
	for i := range maxTips + 1 {
		lots[fmt.Sprintf("bot/dev-a1/%d", i)] = good
	}
	if err := send(fresh(), w.push(server, lots)); err == nil || !strings.Contains(err.Error(), "at a time") {
		t.Errorf("many branches: %v", err)
	}
	// The repo was made public since the last look, and the name of the folder is written in another case on main.
	h = fresh()
	a := (&Identity{InUse: fineToken, Bot: "Me", Private: true, Own: true, Upstreams: []Repo{{"me/app", "R_app"}}, Forks: []Repo{{"me/app", "R_app"}}}).Access("bot/dev-a1/", ownWant)
	a.Client = &http.Client{Transport: h}
	shut := false
	a.Again = func(context.Context) error {
		if shut {
			return errors.New("public now")
		}
		shut = true // at the next look
		return nil
	}
	rules, err := a.Rules()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ask(t, rules, "POST", "https://github.com/me/app.git/git-receive-pack", push, "Content-Type", "application/x-git-receive-pack-request"); err == nil || !strings.Contains(err.Error(), "closed to this sandbox") {
		t.Errorf("a repo that is public now: %v", err)
	}
	h = fresh()
	h.answers[at+treeAt+"/"+root] = strings.Replace(h.answers[at+treeAt+"/"+root], `"tree":[`, `"tree":[{"path":".GitHub","mode":"040000","sha":"`+old+`"},`, 1)
	if err := send(h, push); err == nil {
		t.Error("a folder of main in another case goes unseen")
	}
	// A push whose body was not read.
	r := httptest.NewRequestWithContext(t.Context(), "POST", "https://github.com/me/app.git/git-receive-pack", nil)
	if err := ownRules(t, fresh())["github.com"].Last(r, ""); err == nil {
		t.Error("a push that was not read passes")
	}
}

// Purge looks at the repos of the config only, among all those of the account.
func TestOwnLeftovers(t *testing.T) {
	i := &Identity{Bot: "Me", ID: 7, Own: true, Private: true, Upstreams: []Repo{{"me/app", "R_app"}, {"me/gone", "R_gone"}}, Forks: []Repo{{"me/app", "R_app"}, {"me/gone", "R_gone"}}}
	h := owned()
	h.answers["/repos/me/app"] = h.answers[ownRepo]
	h.answers["/repos/me/app/git/matching-refs/heads/bot/dev-a1"] = `[{"ref":"refs/heads/bot/dev-a1/x"},{"ref":"refs/heads/bot/dev-a12/x"}]`
	client := &http.Client{Transport: h}
	left, unseen, err := i.Pushed(t.Context(), client, fineToken, "bot/dev-a1/")
	if err != nil || !slices.Equal(left, []Branch{{"me/app", "bot/dev-a1/x"}}) || unseen == nil || !strings.Contains(unseen.Error(), "me/gone") || strings.Contains(unseen.Error(), "me/app") {
		t.Fatalf("%v, %v, %v", left, unseen, err)
	}
	h.answers["/repos/me/app/pulls?state=open&per_page=100&head=Me%3Abot%2Fdev-a1%2Fx"] = `[{"number":4,"user":{"login":"Me"},"head":{"ref":"bot/dev-a1/x","repo":{"full_name":"me/app"}}}]`
	h.status["DELETE /repos/me/app/git/refs/heads/bot/dev-a1/x"] = 204
	h.answers["PATCH /repos/me/app/pulls/4"] = "{}"
	var said []string
	if err := i.Delete(t.Context(), client, fineToken, left[0], func(text string) { said = append(said, text) }); err != nil || len(said) != 1 || len(h.wrote) != 2 {
		t.Errorf("%v, %q, %q", err, said, h.wrote)
	}
	good := h.answers["/repos/me/app"]
	h.answers["/repos/me/app"] = strings.Replace(good, "R_app", "R_new", 1)
	if left, unseen, err := i.Pushed(t.Context(), client, fineToken, "bot/dev-a1/"); err != nil || len(left) > 0 || unseen == nil || !strings.Contains(unseen.Error(), "me/app") {
		t.Errorf("another repo took the name: %v, %v, %v", left, unseen, err)
	}
	h.answers["/repos/me/app"] = good
	h.answers["/user"] = `{"login":"You","id":8}`
	if _, _, err := i.Pushed(t.Context(), client, fineToken, "bot/dev-a1/"); err == nil {
		t.Error("another account's token is used")
	}
}

func TestOwnPages(t *testing.T) {
	page := ownWant.TokenPage("a-name-that-is-much-longer-than-forty-characters", 30)
	for _, want := range []string{"/personal-access-tokens/new?name=a-name-that-is-much-longer-than-forty-ch&", "&target_name=Me&", "&expires_in=30&", "&contents=write&issues=write&pull_requests=write"} {
		if !strings.Contains(page, want) {
			t.Errorf("no %s in %s", want, page)
		}
	}
	if strings.Contains(page, "workflows") {
		t.Error("the page asks for workflows")
	}
	own, classic := "https://github.com/settings/personal-access-tokens", "https://github.com/settings/tokens"
	for want, tokens := range map[string][]string{own: {fineToken}, classic: {"ghp" + "_x"}, classic + " and " + own: {"ghp" + "_x", fineToken}} {
		if got := (&Identity{Tokens: tokens}).Page(); got != want {
			t.Errorf("%s, not %s", got, want)
		}
	}
}

func TestWorkflows(t *testing.T) {
	i := &Identity{InUse: fineToken, Upstreams: []Repo{{"me/app", "R_app"}, {"me/none", "R_n"}}}
	h := owned()
	h.answers["/repos/me/app/contents/.github/workflows"] = `[{"name":"ci.yml"}]`
	if repos, err := i.Workflows(context.Background(), &http.Client{Transport: h}); err != nil || !slices.Equal(repos, []string{"me/app"}) {
		t.Errorf("%v %v", repos, err)
	}
	h.status["/repos/me/app/contents/.github/workflows"] = 500
	if _, err := i.Workflows(context.Background(), &http.Client{Transport: h}); err == nil {
		t.Error("no answer passes for no workflow")
	}
}
