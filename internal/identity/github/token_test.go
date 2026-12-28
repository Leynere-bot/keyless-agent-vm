package github

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var works = "ghp" + "_" + strings.Repeat("aB3", 12) // in parts, or it would look like a leak

// hub is GitHub's API for one token, as a transport.
type hub struct {
	scopes, expires string
	answers         map[string]string
	status          map[string]int
	down            bool
	anybody         bool // reads without a login
}

func (h *hub) RoundTrip(r *http.Request) (*http.Response, error) {
	if h.down {
		return nil, errors.New("no network")
	}
	if r.Method != http.MethodGet || r.URL.Host != "api.github.com" || r.URL.Scheme != "https" {
		return nil, errors.New("not a read of the API")
	}
	path := r.URL.RequestURI()
	status, text := http.StatusOK, h.answers[path]
	switch {
	case r.Header.Get("Authorization") != "Bearer "+works && (!h.anybody || r.Header.Get("Authorization") != ""):
		status = http.StatusUnauthorized
	case h.status[path] != 0:
		status = h.status[path]
	case text == "":
		status = http.StatusNotFound
	}
	a := &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text)), Request: r}
	a.Header.Set("Location", "https://api.github.com/user")
	a.Header.Set("X-OAuth-Scopes", h.scopes)
	if h.expires != "" {
		a.Header.Set("github-authentication-token-expiration", h.expires)
	}
	return a, nil
}

const mine = "/user/repos?per_page=100&page=1"

func bot() *hub {
	fork := `{"full_name":"The-Bot/project","node_id":"R_fork","private":false,"fork":true,"owner":{"login":"The-Bot"}`
	other := `{"full_name":"The-Bot/tool","node_id":"R_tool","private":false,"fork":true,"owner":{"login":"The-Bot"}`
	return &hub{scopes: "public_repo", expires: "2027-01-02 15:43:53 UTC", status: map[string]int{}, answers: map[string]string{
		"/user": `{"login":"The-Bot","id":123}`, mine: "[" + other + "}," + fork + "}]",
		"/repos/The-Bot/project": fork + `,"parent":{"full_name":"owner/project"}}`,
		"/repos/The-Bot/tool":    other + `,"parent":{"full_name":"owner/tool"}}`,
		"/repos/Owner/Project":   `{"full_name":"owner/project","node_id":"R_up","private":false}`,
		"/repos/owner/other":     `{"full_name":"owner/other","node_id":"R_other","private":false}`,
	}}
}

func check(t *testing.T, h *hub, token string) (*Identity, error) {
	t.Helper()
	return Check(t.Context(), &http.Client{Transport: h}, token, Want{Repos: []string{"owner/other"}, Upstreams: []string{"Owner/Project"}})
}

func TestCheck(t *testing.T) {
	i, err := check(t, bot(), works)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Repo{"owner/project", "R_up"}); i.Bot != "The-Bot" || i.ID != 123 || i.Token() != works || len(i.Upstreams) != 1 || i.Upstreams[0] != want || len(i.Forks) != 1 || i.Forks[0] != (Repo{"The-Bot/project", "R_fork"}) {
		t.Errorf("%+v", i)
	}
	if !i.Expires.Equal(time.Date(2027, 1, 2, 15, 43, 53, 0, time.UTC)) {
		t.Error(i.Expires)
	}
	if _, err := i.Access("bot/dev-a1/", Want{Repos: []string{"owner/other"}}).Rules(); err != nil {
		t.Error(err)
	}

	private := strings.Replace(bot().answers[mine], `"private":false`, `"private":true`, 1)
	unsaid := strings.Replace(bot().answers[mine], `"private":false,`, "", 1)
	for name, c := range map[string]struct {
		change func(*hub)
		token  string
		unfit  bool
		says   string
	}{
		"revoked":                    {func(*hub) {}, "ghp" + "_" + strings.Repeat("x", 36), false, "refuses this token"},
		"a fine-grained token":       {func(*hub) {}, "github" + "_pat_" + strings.Repeat("x", 80), true, "classic"},
		"more scopes":                {func(h *hub) { h.scopes = "public_repo, workflow" }, works, true, "workflow"},
		"every repo":                 {func(h *hub) { h.scopes = "repo" }, works, true, "public_repo alone"},
		"no scope":                   {func(h *hub) { h.scopes = "" }, works, true, "public_repo alone"},
		"no end":                     {func(h *hub) { h.expires = "" }, works, true, "never expires"},
		"an end that cannot be read": {func(h *hub) { h.expires = "tomorrow" }, works, false, "ends in a way"},
		"no network":                 {func(h *hub) { h.down = true }, works, false, "does not answer"},
		"GitHub is down":             {func(h *hub) { h.status["/user"] = 502 }, works, false, "502"},
		"nobody":                     {func(h *hub) { h.answers["/user"] = "{}" }, works, false, "whose token"},
		"not JSON":                   {func(h *hub) { h.answers[mine] = "x" }, works, false, "cannot be read"},
		"a private repo":             {func(h *hub) { h.answers[mine] = private }, works, true, "private repo"},
		"a repo that may be private": {func(h *hub) { h.answers[mine] = unsaid }, works, true, "private repo"},
		"a role on another repo": {func(h *hub) {
			h.answers[mine] = `[{"full_name":"owner/project","private":false,"fork":true,"owner":{"login":"owner"}}]`
		}, works, true, "has a role on owner/project"},
		"my own account": {func(h *hub) {
			h.answers[mine] = `[{"full_name":"The-Bot/work","private":false,"owner":{"login":"The-Bot"}}]`
		}, works, true, "is it the bot's?"},
		"a repo with a strange name": {func(h *hub) {
			h.answers[mine] = `[{"full_name":"../user","private":false,"fork":true,"owner":{"login":"The-Bot"}}]`
		}, works, false, "does not read"},
		"no fork": {func(h *hub) { h.answers[mine] = "[]" }, works, false, "no fork of Owner/Project"},
		"a fork with no id": {func(h *hub) {
			h.answers["/repos/The-Bot/project"] = strings.Replace(h.answers["/repos/The-Bot/project"], "R_fork", "", 1)
		}, works, false, "no fork of Owner/Project"},
		"a fork that is private since": {func(h *hub) {
			h.answers["/repos/The-Bot/project"] = strings.Replace(h.answers["/repos/The-Bot/project"], "false", "true", 1)
		}, works, false, "no fork of Owner/Project"},
		"a fork that is another one": {func(h *hub) {
			h.answers["/repos/The-Bot/project"] = strings.Replace(h.answers["/repos/The-Bot/project"], "The-Bot/project", "The-Bot/x", 1)
		}, works, false, "no fork of Owner/Project"},
		"a fork of another repo": {func(h *hub) { h.answers["/repos/The-Bot/project"] = h.answers["/repos/The-Bot/tool"] }, works, false, "no fork of Owner/Project"},
		"an upstream that is private": {func(h *hub) {
			h.answers["/repos/Owner/Project"] = `{"full_name":"owner/project","node_id":"R_up","private":true}`
		}, works, false, "as a public repo"},
		"an upstream that is another one": {func(h *hub) { h.answers["/repos/Owner/Project"] = h.answers["/repos/owner/other"] }, works, false, "as a public repo"},
		"an upstream that moved":          {func(h *hub) { h.status["/repos/Owner/Project"] = 301 }, works, false, "another name"},
		"a repo that is not there":        {func(h *hub) { delete(h.answers, "/repos/owner/other") }, works, false, "no public repo owner/other"},
	} {
		h := bot()
		c.change(h)
		_, err := check(t, h, c.token)
		var unfit *UnfitError
		if err == nil || !strings.Contains(err.Error(), c.says) || errors.As(err, &unfit) != c.unfit || strings.Contains(err.Error(), c.token) {
			t.Errorf("%s: %v", name, err)
		}
		if errors.Is(err, ErrRefused) != (name == "revoked") {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func TestManyRepos(t *testing.T) {
	h := bot()
	one := strings.TrimSuffix(strings.TrimPrefix(h.answers[mine], "["), "]")
	first, _, _ := strings.Cut(one, "},{")
	h.answers["/user/repos?per_page=100&page=2"] = h.answers[mine]
	h.answers[mine] = "[" + strings.Repeat(first+"},", 99) + first + "}]"
	if _, err := check(t, h, works); err != nil {
		t.Errorf("a fork on the second page: %v", err)
	}
	for page := 1; page <= maxPages; page++ {
		h.answers[fmt.Sprintf("/user/repos?per_page=100&page=%d", page)] = h.answers[mine]
	}
	if _, err := check(t, h, works); err == nil {
		t.Error("some repos are not looked at")
	}
}

func TestRevoked(t *testing.T) {
	h := bot()
	client := &http.Client{Transport: h}
	if gone, err := Revoked(t.Context(), client, works); gone || err != nil {
		t.Errorf("one that works: %v %v", gone, err)
	}
	if gone, err := Revoked(t.Context(), client, "x"); !gone || err != nil {
		t.Errorf("one that is refused: %v %v", gone, err)
	}
	for _, status := range []int{302, 403, 404, 500} {
		h.status["/user"] = status
		if gone, err := Revoked(t.Context(), client, works); gone || err == nil {
			t.Errorf("%d passes for a revocation: %v", status, err)
		}
	}
	h.down = true
	if gone, err := Revoked(t.Context(), client, works); gone || err == nil {
		t.Errorf("no network passes for a revocation: %v", err)
	}
}

func TestReadToken(t *testing.T) {
	fine := "github" + "_pat_" + strings.Repeat("x", 80)
	for text, want := range map[string]string{
		works: works, "\ufeff" + works + "\r\n": works, fine + "\n": fine,
		"\xff\xfe" + strings.Join(strings.Split(works+"\r\n", ""), "\x00") + "\x00": works, // as PowerShell writes it
		"": "", works[:20]: "", fine[:20]: "", works + "\n" + works: "", "my token: " + works: "", fine + " x": "",
	} {
		if got, ok := ReadToken(text); ok != (want != "") || ok && got != want {
			t.Errorf("%d characters: %v", len(text), ok)
		}
	}
	if (*Identity)(nil).Token() != "" || (&Identity{Tokens: []string{"never tried"}}).Token() != "" {
		t.Error("a token that was not checked is in use")
	}
	i := &Identity{Tokens: []string{"old", "new", "wide"}, InUse: "new"}
	i.Drop("old")
	if i.Token() != "new" || len(i.Tokens) != 2 {
		t.Errorf("%+v", i)
	}
	i.Drop("new")
	if i.Token() != "" || len(i.Tokens) != 1 {
		t.Errorf("%+v", i)
	}
}

// Of several tokens, the proxy adds the one in use.
func TestInUse(t *testing.T) {
	i := &Identity{Tokens: []string{"old", "new", "wide"}, InUse: "new", Bot: "the-bot", Upstreams: []Repo{{"owner/project", "R_up"}}, Forks: []Repo{{"the-bot/project", "R_fork"}}}
	rules, err := i.Access("bot/dev-a1/", Want{Upstreams: []string{"owner/project"}}).Rules()
	if err != nil {
		t.Fatal(err)
	}
	if r, _, err := ask(t, rules, "GET", api+"/repos/owner/project", ""); err != nil || r.Header.Get("Authorization") != "Bearer new" {
		t.Errorf("%v, %q", err, r.Header.Get("Authorization"))
	}
}

// With no token in use, GitHub is read as anybody can, and nothing is written.
func TestNoToken(t *testing.T) {
	rules, err := (&Identity{Tokens: []string{works}, Bot: "the-bot", Forks: []Repo{{"the-bot/project", "R_fork"}}}).Access("bot/dev-a1/", Want{Upstreams: []string{"owner/project"}}).Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{api + "/repos/owner/project", api + "/user", "https://github.com/owner/project/info/refs?service=git-upload-pack"} {
		if r, _, err := ask(t, rules, "GET", to, ""); err != nil || r.Header.Get("Authorization") != "" {
			t.Errorf("%s: %v, %d logins", to, err, len(r.Header["Authorization"]))
		}
	}
	if _, _, err := ask(t, rules, "GET", "https://github.com/the-bot/project/info/refs?service=git-receive-pack", ""); err == nil {
		t.Error("a push passes")
	}
	if r, _, _ := ask(t, rules, "POST", api+"/graphql", `{"query":"{ viewer { login } }"}`); r.Header.Get("Authorization") != "" {
		t.Error("signed")
	}
}

// What gh sends for its commands on pull requests, as F3 recorded it, with other names.
func TestRealGh(t *testing.T) {
	a := access(&fake{})
	a.Branches, a.Upstreams = "bot/x-abc123/", []Repo{{"someone/project", "R_up"}}
	all, _ := filepath.Glob("testdata/gh/*.json")
	if len(all) != 8 {
		t.Fatalf("%d requests", len(all))
	}
	for _, path := range all {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rules, err := a.Rules()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ask(t, rules, "POST", api+"/graphql", string(b)); err != nil {
			t.Errorf("%s: %v", path, err)
		}
		if strings.Contains(path, "Create") {
			for what, other := range map[string]string{"another repo": strings.Replace(string(b), "R_up", "R_x", 1), "another sandbox's branch": strings.Replace(string(b), "x-abc123", "x-abc124", 1)} {
				if _, _, err := ask(t, rules, "POST", api+"/graphql", other); err == nil {
					t.Errorf("%s passes", what)
				}
			}
		}
	}
}
