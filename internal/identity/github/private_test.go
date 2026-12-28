package github

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

const (
	upstream = "/repos/org/Project"
	member   = "/orgs/org/members/The-Bot"
)

// closedHub is GitHub for a bot that works on a private repo of an organization, and has a public fork besides.
func closedHub() *hub {
	fork := `{"full_name":"The-Bot/project","node_id":"R_fork","private":true,"fork":true,"owner":{"login":"The-Bot"}`
	other := `{"full_name":"The-Bot/tool","node_id":"R_tool","private":false,"fork":true,"owner":{"login":"The-Bot"}}`
	up := `{"full_name":"org/project","node_id":"R_up","private":true,"owner":{"login":"org","type":"Organization"},"permissions":{"admin":false,"maintain":false,"push":false,"triage":false,"pull":true}}`
	h := bot()
	h.scopes = "repo"
	h.answers[mine] = "[" + other + "," + fork + "}," + up + "]"
	h.answers["/repos/The-Bot/project"] = fork + `,"parent":{"full_name":"org/project"}}`
	h.answers[upstream] = up
	return h
}

var closed = Want{Repos: []string{"owner/other"}, Upstreams: []string{"org/Project"}, Private: true}

func TestPrivate(t *testing.T) {
	try := func(h *hub, want Want) (*Identity, error) {
		return Check(t.Context(), &http.Client{Transport: h}, works, want)
	}
	i, err := try(closedHub(), closed)
	if err != nil {
		t.Fatal(err)
	}
	if !i.Private || len(i.Upstreams) != 1 || i.Upstreams[0] != (Repo{"org/project", "R_up"}) || len(i.Forks) != 1 || i.Forks[0] != (Repo{"The-Bot/project", "R_fork"}) {
		t.Errorf("%+v %+v", i.Upstreams, i.Forks)
	}
	in := func(path, from, to string) func(*hub) {
		return func(h *hub) {
			if !strings.Contains(h.answers[path], from) {
				t.Errorf("%s has no %s", path, from)
			}
			h.answers[path] = strings.Replace(h.answers[path], from, to, 1)
		}
	}
	more := func(one string) func(*hub) { return in(mine, "]", ","+one+"]") }
	for name, c := range map[string]struct {
		change func(*hub)
		unfit  bool
		says   string
	}{
		"the scope of public repos": {func(h *hub) { h.scopes = "public_repo" }, true, "must be repo alone"},
		"more scopes":               {func(h *hub) { h.scopes = "repo, workflow" }, true, "must be repo alone"},
		"another private repo": {more(`{"full_name":"org/secret","node_id":"R_s","private":true,"owner":{"login":"org"},"permissions":{"pull":true}}`),
			false, "no upstream of the config, org/secret"},
		"one of the bot's": {more(`{"full_name":"The-Bot/notes","node_id":"R_n","private":true,"fork":false,"owner":{"login":"The-Bot"}}`), true, "is it the bot's?"},
		"its fork of another one": {more(`{"full_name":"The-Bot/secret","node_id":"R_s","private":true,"fork":true,"owner":{"login":"The-Bot"}}`),
			false, "The-Bot/secret"},
		"a role on a public repo":      {more(`{"full_name":"org/site","node_id":"R_s","private":false,"owner":{"login":"org"}}`), true, "has a role on org/site"},
		"a repo that may be private":   {more(`{"full_name":"org/odd","node_id":"R_o","owner":{"login":"org"}}`), false, "org/odd"},
		"the Write role":               {in(upstream, `"push":false`, `"push":true`), false, "more than read"},
		"the Triage role":              {in(upstream, `"triage":false`, `"triage":true`), false, "more than read"},
		"a role that is not known":     {in(upstream, `"admin":false`, `"deploy":true`), false, "more than read"},
		"a role that is not said":      {in(upstream, `,"permissions":{"admin":false,"maintain":false,"push":false,"triage":false,"pull":true}`, ""), false, "does not say"},
		"a repo of a personal account": {in(upstream, "Organization", "User"), false, "no organization"},
		"an owner that is not said":    {in(upstream, `,"type":"Organization"`, ""), false, "no organization"},
		"a public upstream":            {in(upstream, `"private":true`, `"private":false`), false, "as a private repo"},
		"an upstream made public": {func(h *hub) {
			in(upstream, `"private":true`, `"private":false`)(h)
			in(mine, `"node_id":"R_up","private":true`, `"node_id":"R_up","private":false`)(h)
		}, false, "is public now"},
		"an upstream that is not there":  {func(h *hub) { delete(h.answers, upstream) }, false, "no private repo org/Project"},
		"a member":                       {func(h *hub) { h.status[member] = 204 }, false, "is a member of org"},
		"a membership told in other way": {func(h *hub) { h.answers[member] = "{}" }, false, "does not say"},
		"a membership that is elsewhere": {func(h *hub) { h.status[member] = 302 }, false, "302"},
		"a membership that is refused":   {func(h *hub) { h.status[member] = 403 }, false, "403"},
		"no fork":                        {in(mine, "The-Bot/project", "The-Bot/x"), false, ""},
		"a fork that is public":          {in("/repos/The-Bot/project", `"private":true`, `"private":false`), false, "no fork of org/Project"},
		"a repo to read that is private": {in("/repos/owner/other", `"private":false`, `"private":true`), false, "as a public repo"},
	} {
		h := closedHub()
		c.change(h)
		_, err := try(h, closed)
		var unfit *UnfitError
		if err == nil || !strings.Contains(err.Error(), c.says) || errors.As(err, &unfit) != c.unfit {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A sandbox for public repos, with the token of its own scope, sees none of it.
	if _, err := check(t, bot(), works); err != nil {
		t.Error(err)
	}
	h := closedHub()
	h.scopes = "public_repo"
	if _, err := try(h, Want{Upstreams: []string{"org/Project"}}); err == nil {
		t.Error("a private repo passes for a public one")
	}
}

// A start that was interrupted can leave the identity of one kind of repos with the config of the other: its token opens nothing.
func TestAnotherKind(t *testing.T) {
	public := Want{Repos: closed.Repos, Upstreams: closed.Upstreams}
	for name, c := range map[string]struct {
		held bool // private repos
		want Want
		open bool // the token is added
	}{
		"private repos, and a public config":  {true, public, false},
		"public repos, and a private config":  {false, closed, false},
		"private repos, and a private config": {true, closed, true},
		"public repos, and a public config":   {false, public, true},
	} {
		a := (&Identity{Tokens: []string{works}, InUse: works, Bot: "The-Bot", Upstreams: []Repo{{"org/project", "R_up"}}, Forks: []Repo{{"The-Bot/project", "R_fork"}}, Private: c.held}).Access("bot/dev-a1/", c.want)
		if a.Private != c.want.Private || (a.Again != nil) != (c.open && c.held) {
			t.Errorf("%s: private %v, looked at again %v", name, a.Private, a.Again != nil)
		}
		a.Again = nil // it would ask GitHub
		rules, err := a.Rules()
		if err != nil {
			t.Fatal(err)
		}
		for _, to := range []string{api + "/repos/org/project/contents/x", "https://github.com/org/project/info/refs?service=git-upload-pack"} {
			if r, _, err := ask(t, rules, "GET", to, ""); err != nil || (r.Header.Get("Authorization") != "") != c.open {
				t.Errorf("%s: %s: %v, %d logins", name, to, err, len(r.Header["Authorization"]))
			}
		}
		if _, _, err := ask(t, rules, "GET", "https://github.com/The-Bot/project/info/refs?service=git-receive-pack", ""); (err == nil) != c.open {
			t.Errorf("%s: a push: %v", name, err)
		}
	}
}

func TestKeeps(t *testing.T) {
	before := &Identity{Private: true, Upstreams: []Repo{{"Org/project", "R_up"}}}
	for name, want := range map[string]Want{
		"no GitHub":              {},
		"public repos":           {Upstreams: []string{"org/site"}},
		"another organization's": {Upstreams: []string{"org/project", "other/project"}, Private: true},
	} {
		if err := before.Keeps(want); err == nil {
			t.Errorf("%s: not refused", name)
		}
		for _, free := range []*Identity{nil, {}, {Upstreams: before.Upstreams}} {
			if err := free.Keeps(want); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	if err := before.Keeps(Want{Upstreams: []string{"org/other"}, Private: true}); err != nil {
		t.Error(err)
	}
}

// The token is looked at again within the hour, and GitHub is closed as long as it opens something else.
func TestStill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, looks := closedHub(), 0
		i, err := Check(t.Context(), &http.Client{Transport: h}, works, closed)
		if err != nil {
			t.Fatal(err)
		}
		a := i.Access("bot/dev-a1/", closed)
		a.Client.Transport = h
		if no := (&Identity{Bot: "The-Bot"}).Access("bot/dev-a1/", closed); !a.Private || !no.Private || no.Again != nil {
			t.Errorf("with a token and without: %v %v", a.Private, no.Private)
		}
		again := a.Again
		a.Again = func(ctx context.Context) error { looks++; return again(ctx) }
		rules, err := a.Rules()
		if err != nil {
			t.Fatal(err)
		}
		all := func(open bool, after int) {
			t.Helper()
			for _, to := range []string{api + "/repos/org/project", api + "/user", "https://github.com/org/project/info/refs?service=git-upload-pack", "https://github.com/org/project/pulls"} {
				if _, _, err := ask(t, rules, "GET", to, ""); (err == nil) != open || err != nil && (!strings.Contains(err.Error(), "closed to this sandbox") || strings.Contains(err.Error(), "more than read")) {
					t.Errorf("%s: %v", to, err)
				}
			}
			if _, _, err := ask(t, rules, "POST", api+"/graphql", `{"query":"{ viewer { login } }"}`); (err == nil) != open {
				t.Errorf("a query: %v", err)
			}
			if looks != after {
				t.Errorf("%d looks, not %d", looks, after)
			}
		}
		all(true, 1)
		h.answers[upstream] = strings.Replace(h.answers[upstream], `"push":false`, `"push":true`, 1)
		time.Sleep(time.Hour - time.Second)
		all(true, 1)
		time.Sleep(time.Second)
		all(false, 2)
		h.answers[upstream] = strings.Replace(h.answers[upstream], `"push":true`, `"push":false`, 1)
		all(false, 2)
		time.Sleep(time.Minute)
		all(true, 3)
		h.down = true // no answer is no yes
		time.Sleep(time.Hour)
		all(false, 4)
		if public := (&Identity{InUse: works, Bot: "the-bot"}).Access("bot/dev-a1/", Want{}); public.Again != nil {
			t.Error("a sandbox for public repos is looked at too")
		}
	})
}

// A client that leaves does not make the answer for the others, and a clock that is set back does not make an old one last.
func TestStillAlone(t *testing.T) {
	looks, now := 0, time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	g := &rules{Access: Access{Again: func(ctx context.Context) error { looks++; return ctx.Err() }}, turn: make(chan struct{}, 1), now: func() time.Time { return now }}
	gone, leave := context.WithCancel(t.Context())
	leave()
	for range 100 { // a request that is over may find its turn free, or not
		_ = g.still(gone)
	}
	if err := g.still(t.Context()); err != nil || looks != 1 {
		t.Errorf("%v, %d looks", err, looks)
	}
	now = now.Add(-24 * time.Hour)
	if err := g.still(t.Context()); err != nil || looks != 2 {
		t.Errorf("a clock set back: %v, %d looks", err, looks)
	}
	g.turn <- struct{}{}
	if err := g.still(gone); err == nil {
		t.Error("goes on without its turn")
	}
}

// With more than the Read role, GitHub runs the workflow of a pull request without an approval, and an owner's own workflow can
// trust who comments: each write waits for a look of its own, once it is read whole.
func TestStillBeforeWrites(t *testing.T) {
	const pulls = api + "/repos/owner/project/pulls"
	pushed := "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/bot/dev-a1/x\x00report-status"
	pushed = fmt.Sprintf("%04x%s0000PACK", len(pushed)+4, pushed)
	for name, w := range map[string][]string{
		"a pull request":    {"POST", pulls, `{"title":"t","base":"main","head":"the-bot:bot/dev-a1/x"}`},
		"by GraphQL":        {"POST", api + "/graphql", `{"query":"mutation { createPullRequest(input: {repositoryId: \"R_up\", headRefName: \"the-bot:bot/dev-a1/x\", baseRefName: \"main\", title: \"t\"}) { clientMutationId } }"}`},
		"a push":            {"POST", web + "/the-bot/project.git/git-receive-pack", pushed, "Content-Type", "application/x-git-receive-pack-request"},
		"a comment":         {"POST", api + "/repos/owner/project/issues/7/comments", `{"body":"x"}`},
		"a comment removed": {"DELETE", api + "/repos/owner/project/issues/comments/10", ""},
		"a changed comment": {"PATCH", api + "/repos/owner/project/issues/comments/10", `{"body":"x"}`},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				looks, raised := 0, false
				a := access(&fake{answers: map[string]string{
					"/repos/owner/project/issues/7":           `{"user":{"login":"the-bot"},"pull_request":{"url":"x"}}`,
					"/repos/owner/project/issues/comments/10": `{"user":{"login":"the-bot"}}`,
				}})
				a.Private, a.Again = true, func(context.Context) error {
					looks++
					if raised {
						return errors.New("more than read")
					}
					return nil
				}
				rules, err := a.Rules()
				if err != nil {
					t.Fatal(err)
				}
				write := func() error { _, _, err := ask(t, rules, w[0], w[1], w[2], w[3:]...); return err }
				if err := write(); err != nil || looks != 2 {
					t.Fatalf("%v, %d looks", err, looks)
				}
				if _, _, err := ask(t, rules, "GET", pulls, ""); err != nil || looks != 2 {
					t.Errorf("a read: %v, %d looks", err, looks)
				}
				raised = true
				if err := write(); err == nil || !strings.Contains(err.Error(), "closed to this sandbox") || looks != 3 {
					t.Errorf("a write once the role is raised: %v, %d looks", err, looks)
				}
				if _, _, err := ask(t, rules, "GET", pulls, ""); err == nil || looks != 3 {
					t.Errorf("a read after it: %v, %d looks", err, looks)
				}
			})
		})
	}
}

// The two expressions are what the scans replaced, for names of hosts that can exist (253 characters): they find no login in
// what is left.
func FuzzPrivateAnswer(f *testing.F) {
	clone := regexp.MustCompile(`("temp_clone_token"\s*:\s*")[^"]*`)
	link := regexp.MustCompile(`https://(?:codeload\.github\.com|[\w.-]{1,231}\.githubusercontent\.com|[\w.-]{1,231}\.blob\.core\.windows\.net)/[^"\s<>]*?(?:[?&;]|\\u0026)(?:token|jwt|sig)=[^"&\s<>\\]+`)
	named := regexp.MustCompile(`(token|jwt|sig)=`)
	const raw = "https://raw.githubusercontent.com/o/r/main/a?"
	for _, s := range []string{
		`{"temp_clone_token" : "SECRET","x":1}`, `"temp_clone_token"temp_clone_token":"SECRET"`, `{"x":"` + raw + `a=b\u0026token=SECRET\u0026c=d"}`,
		`{"x":"https://a1.blob.core.windows.net/a?sig=SECRET&jwt=SECRET;token=SECRET"}`, `{"x":"https://example.com/?to=` + raw + `token=SECRET"}`,
		`<img src="https://codeload.github.com/o/r?jwt=SECRET&to=https://example.com/?token=mine">`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if got, want := withoutCloneTokens(body), clone.ReplaceAll(body, []byte("$1")); !bytes.Equal(got, want) {
			t.Errorf("%q becomes %q, not %q", body, got, want)
		}
		clean := withoutLinkTokens(body)
		if left := link.Find(clean); left != nil {
			t.Errorf("%q leaves %q", body, left)
		}
		if len(clean) > len(body) || !named.Match(body) && !bytes.Equal(clean, body) {
			t.Errorf("%q becomes %q", body, clean)
		}
	})
}

// What a sandbox pushed comes back in an answer: it must not cost my machine more than its size. A busy machine makes one
// measure long, not each of five.
func TestHostileAnswer(t *testing.T) {
	g := &rules{held: make(chan struct{}, 1)}
	for _, part := range []string{"https://codeload.github.com/", "https://codeload.github.com/?a", "https://a.githubusercontent.com/x?token", "https://", "?token=", `"temp_clone_token" `, `"temp_clone_token"`, `"temp_clone_token":"`} {
		body := strings.Repeat(part, maxHeld/len(part))
		const limit = 3 * time.Second // under the race detector, as in CI, two regular expressions took over 6 s and 20 s
		took := limit + 1
		for try := 0; try < 5 && took > limit; try++ {
			a := &http.Response{Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: httptest.NewRequest("GET", api, nil)}
			begin := time.Now()
			if err := g.withoutTokens(a); err != nil {
				t.Fatal(err)
			}
			took = time.Since(begin)
			_ = a.Body.Close()
			t.Logf("%q: %v", part, took)
		}
		if took > limit {
			t.Errorf("%q: %v for %d MB, five times", part, took, len(body)>>20)
		}
	}
}

func privateRules(t *testing.T) map[string]*proxy.Rule {
	t.Helper()
	a := access(&fake{})
	a.Private = true
	rules, err := a.Rules()
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// GitHub shows the owner of a repo what is downloaded from it, so a sandbox with private code reads only the repos it has.
func TestPrivateReads(t *testing.T) {
	const web = "https://github.com"
	rules := privateRules(t)
	for _, to := range []string{api + "/repos/owner/project", api + "/repos/the-bot/project/branches", api + "/repos/Owner/Other/releases", api + "/", api + "/user", api + "/rate_limit",
		web + "/owner/project/info/refs?service=git-upload-pack", web + "/owner/other.git/info/refs?service=git-upload-pack", web + "/owner/other/releases/download/v1/a", web + "/cli/cli/releases/download/v" + GhVersion + "/gh_" + GhVersion + "_linux_arm64.tar.gz"} {
		if _, _, err := ask(t, rules, "GET", to, "", "Range", "bytes=9-"); err != nil {
			t.Errorf("%s: %v", to, err)
		}
	}
	for _, to := range []string{api + "/repos/jdx/mise/releases", api + "/repos/jdx/mise", api + "/repositories/1/issues?page=2", api + "/search/code?q=x", api + "/users/jdx", api + "/gists/1", api + "/repos/cli/cli/releases/assets/1", api + "/repos/owner%2Fproject/x/y",
		web + "/jdx/mise/releases/download/v1/a", web + "/jdx/mise/info/refs?service=git-upload-pack", web + "/cli/cli/info/refs?service=git-upload-pack", web + "/cli/cli/releases/tag/v1", web + "/cli/cli/releases/download/v0.5.0/gh_0.5.0_linux_amd64.tar.gz", web + "/cli/cli/releases/download/v" + GhVersion + "/gh_" + GhVersion + "_linux_386.tar.gz", web + "/cli/cli/releases/download/v" + GhVersion + "/gh_" + GhVersion + "_linux_amd64.tar.gz?x=1", web + "/jdx/mise", web + "/", web + "/owner/project/../../jdx/mise/x"} {
		if _, _, err := ask(t, rules, "GET", to, ""); err == nil || !strings.Contains(err.Error(), "identities.github.repos") {
			t.Errorf("%s: %v", to, err)
		}
	}
	for accept, pass := range map[string]bool{"application/vnd.github.v3.diff": true, "application/vnd.github+json": true, "application/vnd.github.raw": true, "text/HTML": false, "application/vnd.github.html": false, "application/vnd.github.full+json": false} {
		if _, _, err := ask(t, rules, "GET", api+"/repos/owner/project", "", "Accept", accept); (err == nil) != pass {
			t.Errorf("%s: %v", accept, err)
		}
	}
	const kind = "application/x-git-upload-pack-request"
	if _, _, err := ask(t, rules, "POST", web+"/jdx/mise/git-upload-pack", "0000", "Content-Type", kind); err == nil {
		t.Error("another repo is cloned")
	}
	if _, _, err := ask(t, rules, "POST", web+"/owner/project/git-upload-pack", "0000", "Content-Type", kind); err != nil {
		t.Error(err)
	}
	if r, _, _ := ask(t, rules, "GET", api+"/repos/owner/project", "", "Range", "bytes=9-", "Accept-Encoding", "gzip"); r.Header.Get("Range") != "" || r.Header.Get("Accept-Encoding") != "identity" {
		t.Errorf("an answer that cannot be read: %v", r.Header)
	}
}

// What GitHub says of a private repo comes with logins to it: none enters the sandbox.
func TestPrivateAnswers(t *testing.T) {
	g := &rules{held: make(chan struct{}, 2)}
	rule := &proxy.Rule{Answer: g.withoutTokens}
	if privateRules(t)["api.github.com"].Answer == nil {
		t.Error("the answers are not read")
	}
	get := func(body string, headers ...string) (http.Header, string, error) {
		ctx, end := context.WithTimeout(t.Context(), 5*time.Second) // a lost place would have it wait for ever
		defer end()
		a := &http.Response{Header: http.Header{"Content-Length": {"1"}}, ContentLength: 1, Body: io.NopCloser(strings.NewReader(body)), Request: httptest.NewRequestWithContext(ctx, "GET", api, nil)}
		for pair := range slices.Chunk(headers, 2) {
			a.Header.Set(pair[0], pair[1])
		}
		if err := rule.Answer(a); err != nil {
			return nil, "", err
		}
		b, err := io.ReadAll(a.Body)
		_ = a.Body.Close()
		length := len(b)
		if body == "" { // an answer to HEAD keeps the length it gives
			length = 1
		}
		if a.ContentLength != int64(length) || a.Header.Get("Content-Length") != strconv.Itoa(length) {
			t.Errorf("%d bytes, said %d and %s", len(b), a.ContentLength, a.Header.Get("Content-Length"))
		}
		return a.Header, string(b), err
	}
	const raw, archive = "https://raw.githubusercontent.com/o/r/main/a?", "https://codeload.github.com/o/r/legacy.tar.gz/main?"
	for _, one := range [][2]string{ // GitHub's answer, then what enters the sandbox
		{`{"name":"r","temp_clone_token":"SECRET","x":1}`, `{"name":"r","temp_clone_token":"","x":1}`},
		{`[{"base":{"temp_clone_token" : "SECRET"}},{"temp_clone_token":""}]`, `[{"base":{"temp_clone_token" : ""}},{"temp_clone_token":""}]`},
		{`"temp_clone_token"temp_clone_token"` + "\f:\f" + `"SECRET"`, `"temp_clone_token"temp_clone_token"` + "\f:\f" + `""`},
		{`{"temp_clone_token": "SECRET`, `{"temp_clone_token": "`},
		{`{"x":"temp_clone_token","temp_clone_token"` + "\n:\t" + `"SECRET","y":"z"}`, `{"x":"temp_clone_token","temp_clone_token"` + "\n:\t" + `"","y":"z"}`},
		{`{"temp_clone_token":null}`, `{"temp_clone_token":null}`},
		{`{"download_url":"` + raw + `token=SECRET","size":2}`, `{"download_url":"` + raw + `token=","size":2}`},
		{`{"download_url":"` + raw + `a=b\u0026token=SECRET\u0026c=d"}`, `{"download_url":"` + raw + `a=b\u0026token=\u0026c=d"}`},
		{`{"data":{"tarballUrl":"` + archive + `token=SECRET"}}`, `{"data":{"tarballUrl":"` + archive + `token="}}`},
		{`{"download_url":"https://media.githubusercontent.com/media/o/r/main/a?token=SECRET"}`, `{"download_url":"https://media.githubusercontent.com/media/o/r/main/a?token="}`},
		{`{"x":"https://a1.blob.core.windows.net/a?se=1&sig=SECRET%3D&sp=r"}`, `{"x":"https://a1.blob.core.windows.net/a?se=1&sig=&sp=r"}`},
		{`<img src="https://private-user-images.githubusercontent.com/1/2.png?jwt=SECRET">`, `<img src="https://private-user-images.githubusercontent.com/1/2.png?jwt=">`},
		{`{"x":"https://a1.blob.core.windows.net/a?sig=SECRET&jwt=SECRET;token=SECRET"}`, `{"x":"https://a1.blob.core.windows.net/a?sig=&jwt="}`},
		{`{"x":"https://example.com/?to=` + raw + `token=SECRET","y":"token=mine"}`, `{"x":"https://example.com/?to=` + raw + `token=","y":"token=mine"}`},
		{raw + "token=SECRET", raw + "token="},
		{`{"x":"` + raw + `token=SECRET&to=https://example.com/"}`, `{"x":"` + raw + `token=&to=https://example.com/"}`},
		{`{"x":"https://codeload.github.com?token=mine","y":"https://raw.githubusercontent.com.example.com/a?token=mine","z":"https://githubusercontent.com/a?token=mine"}`, `{"x":"https://codeload.github.com?token=mine","y":"https://raw.githubusercontent.com.example.com/a?token=mine","z":"https://githubusercontent.com/a?token=mine"}`},
		{`{"x":"` + raw + `my_token=mine&a=b=c"}`, `{"x":"` + raw + `my_token=mine&a=b=c"}`},
		{`func f() { get("https://example.com/?token=mine") }`, `func f() { get("https://example.com/?token=mine") }`},
		{"", ""},
	} {
		body, want := one[0], one[1]
		if _, got, err := get(body); err != nil || got != want {
			t.Errorf("%s: %s, %v", body, got, err)
		}
	}
	const file = "https://release-assets.githubusercontent.com/1/2?sig=SECRET"
	for _, one := range [][2]string{
		{archive + "token=SECRET", strings.TrimSuffix(archive, "?")},
		{"https://x1.blob.core.windows.net/logs/1.zip?sv=1&sig=SECRET", "https://x1.blob.core.windows.net/logs/1.zip"},
		{file, file},
		{api + "/repositories/1?page=2", api + "/repositories/1?page=2"},
	} {
		to, want := one[0], one[1]
		if h, _, err := get("", "Location", to); err != nil || h.Get("Location") != want {
			t.Errorf("%s: %v %v", to, h, err)
		}
	}
	for range cap(g.held) + 1 { // each gives its place back, a refused one too
		_, _, _ = get(strings.Repeat("a", maxHeld+1))
		if len(g.held) != 0 {
			t.Fatal("a place is lost")
		}
	}
	for range cap(g.held) {
		g.held <- struct{}{}
	}
	over, end := context.WithCancel(t.Context())
	end()
	if err := g.withoutTokens(&http.Response{Header: http.Header{}, Body: http.NoBody, Request: httptest.NewRequestWithContext(over, "GET", api, nil)}); err == nil {
		t.Error("held with no place left")
	}
	for range cap(g.held) {
		<-g.held
	}
	if _, _, err := get("x", "Content-Encoding", "gzip"); err == nil {
		t.Error("an answer that cannot be read passes")
	}
	if _, _, err := get(strings.Repeat("a", maxHeld+1)); err == nil {
		t.Error("an answer that is too long passes")
	}
	rules, _ := rulesOf(t)
	if rules["api.github.com"].Answer != nil {
		t.Error("the answers of a sandbox for public repos are held")
	}
}

// A private fork is out of sight without a token, which is not the same as gone.
func TestPrivateOutOfSight(t *testing.T) {
	h := closedHub()
	h.anybody, h.answers["/users/The-Bot/repos?per_page=100&page=1"] = true, "[]"
	i := &Identity{Bot: "The-Bot", Private: true, Forks: []Repo{{"The-Bot/project", "R_fork"}}}
	got, unseen, err := i.Pushed(t.Context(), &http.Client{Transport: h}, "", mark)
	if err != nil || len(got) != 0 || unseen == nil || !strings.Contains(unseen.Error(), "is private") {
		t.Errorf("%v %v %v", got, unseen, err)
	}
	h.answers["/repos/The-Bot/project/git/matching-refs/heads/bot/dev-a1"] = `[{"ref":"refs/heads/bot/dev-a1/work"}]`
	h.answers["/repos/The-Bot/tool/git/matching-refs/heads/bot/dev-a1"] = "[]"
	if got, unseen, err = i.Pushed(t.Context(), &http.Client{Transport: h}, works, mark); err != nil || unseen != nil || len(got) != 1 {
		t.Errorf("with its token: %v %v %v", got, unseen, err)
	}
}
