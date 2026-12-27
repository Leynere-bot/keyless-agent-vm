package github

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const mark = "bot/dev-a1/"

var held = &Identity{Bot: "the-bot", Forks: []Repo{{"the-bot/Project", "R_fork"}}}

// forks is GitHub with two forks of the bot, and nothing left on them.
func forks() *hub {
	h := bot()
	h.answers[mine] = strings.TrimSuffix(h.answers[mine], "]") + `,{"full_name":"owner/project","private":false,"fork":true,"owner":{"login":"owner"}}]`
	for _, fork := range []string{"project", "tool"} {
		at := "/repos/The-Bot/" + fork
		for _, l := range lasting {
			h.answers[at+l.read+"?per_page=100"] = "[]"
		}
		h.answers[at+"/collaborators?per_page=100"] = `[{"login":"the-bot"}]`
		h.answers[at+"/actions/runs?per_page=1"] = `{"total_count":0,"workflow_runs":[]}`
		h.answers[at+"/git/matching-refs/heads/bot/dev-a1"] = "[]"
	}
	return h
}

func TestOutlasts(t *testing.T) {
	const project = "/repos/The-Bot/project"
	for name, c := range map[string]struct {
		change        func(*hub)
		found, unread string // the start of each line, none when empty
	}{
		"nothing":      {func(*hub) {}, "", ""},
		"a deploy key": {func(h *hub) { h.answers[project+"/keys?per_page=100"] = `[{"id":1,"title":"x"}]` }, "1 deploy key(s): https://github.com/The-Bot/project/settings/keys", ""},
		"webhooks":     {func(h *hub) { h.answers[project+"/hooks?per_page=100"] = `[{"id":1},{"id":2}]` }, "2 webhook(s): https://github.com/The-Bot/project/settings/hooks", ""},
		"a collaborator": {func(h *hub) {
			h.answers[project+"/collaborators?per_page=100"] = `[{"login":"The-Bot"},{"login":"other"}]`
		}, "1 collaborator(s): ", ""},
		"an invitation":  {func(h *hub) { h.answers[project+"/invitations?per_page=100"] = `[{"id":1}]` }, "1 invitation to collaborate(s): ", ""},
		"a workflow ran": {func(h *hub) { h.answers[project+"/actions/runs?per_page=1"] = `{"total_count":3}` }, "Actions, with 3 run(s) of workflows: https://github.com/The-Bot/project/actions", ""},
		"on a fork that the config does not list": {func(h *hub) { h.answers["/repos/The-Bot/tool/keys?per_page=100"] = `[{"id":1}]` }, "1 deploy key(s): https://github.com/The-Bot/tool/", ""},
		"webhooks that the token may not read":    {func(h *hub) { h.status[project+"/hooks?per_page=100"] = 403 }, "", "webhooks: https://github.com/The-Bot/project/settings/hooks"},
		"on a repo that is no fork any more": {func(h *hub) {
			h.answers[mine] = strings.ReplaceAll(h.answers[mine], `"fork":true`, `"fork":false`)
			h.answers[project+"/keys?per_page=100"] = `[{"id":1}]`
		}, "1 deploy key(s): https://github.com/The-Bot/project/", ""},
		"a fork that is not listed": {func(h *hub) { h.answers[mine] = "[]" }, "", "all of it: https://github.com/the-bot/Project"},
		"runs that are not said":    {func(h *hub) { h.answers[project+"/actions/runs?per_page=1"] = `{}` }, "", "runs of workflows: "},
	} {
		h := forks()
		c.change(h)
		found, unread, err := held.Outlasts(t.Context(), &http.Client{Transport: h}, works)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for what, one := range map[string]struct {
			got  []string
			want string
		}{"found": {found, c.found}, "unread": {unread, c.unread}} {
			if one.want == "" && len(one.got) != 0 || one.want != "" && (len(one.got) != 1 || !strings.HasPrefix(one.got[0], one.want)) {
				t.Errorf("%s: %s %q", name, what, one.got)
			}
		}
	}

	if _, _, err := (&Identity{Bot: "somebody"}).Outlasts(t.Context(), &http.Client{Transport: forks()}, works); err == nil {
		t.Error("the forks of another account are taken for the bot's")
	}
	h := forks()
	h.down = true
	if _, _, err := held.Outlasts(t.Context(), &http.Client{Transport: h}, works); err == nil {
		t.Error("nothing is found with no network, and it is not said")
	}
}

func TestPushed(t *testing.T) {
	const refs = "/repos/The-Bot/project/git/matching-refs/heads/bot/dev-a1"
	full := func() *hub {
		h := forks()
		h.answers[refs] = `[{"ref":"refs/heads/bot/dev-a1/work"},{"ref":"refs/heads/bot/dev-a12/work"}]`
		return h
	}
	get := func(h *hub, token, branches string) ([]Branch, error) {
		got, unseen, err := held.Pushed(t.Context(), &http.Client{Transport: h}, token, branches)
		return got, errors.Join(err, unseen)
	}
	want := []Branch{{"The-Bot/project", mark + "work"}}
	if got, err := get(full(), works, mark); err != nil || !slices.Equal(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
	h := full()
	h.answers[mine] = strings.ReplaceAll(h.answers[mine], `"fork":true`, `"fork":false`)
	if got, err := get(h, works, mark); err != nil || !slices.Equal(got, want) {
		t.Errorf("on a repo that is no fork any more: %+v, %v", got, err)
	}
	h = full()
	h.answers[mine] = strings.ReplaceAll(h.answers[mine], "The-Bot/project", "The-Bot/renamed")
	h.answers["/repos/The-Bot/renamed/git/matching-refs/heads/bot/dev-a1"] = h.answers[refs]
	if got, err := get(h, works, mark); err != nil || len(got) != 1 || got[0].Fork != "The-Bot/renamed" {
		t.Errorf("a fork that was renamed: %+v, %v", got, err)
	}
	h = full()
	h.answers["/users/the-bot/repos?per_page=100&page=1"], h.anybody = h.answers[mine], true
	if got, err := get(h, "", mark); err != nil || !slices.Equal(got, want) {
		t.Errorf("with no token: %+v, %v", got, err)
	}
	for _, branches := range []string{"", "bot/", "main", "bot/dev-a1", "bot/dev-a1/../"} {
		if _, err := get(full(), works, branches); err == nil {
			t.Errorf("%q is taken for the start of a sandbox's branches", branches)
		}
	}
	for name, change := range map[string]func(*hub){
		"no network":                    func(h *hub) { h.down = true },
		"branches that cannot be read":  func(h *hub) { h.status[refs] = 502 },
		"a branch with a strange name":  func(h *hub) { h.answers[refs] = `[{"ref":"refs/heads/bot/dev-a1/a b"}]` },
		"a fork that is not listed":     func(h *hub) { h.answers[mine] = "[]" },
		"the token is of another login": func(h *hub) { h.answers["/user"] = `{"login":"owner"}` },
	} {
		h := full()
		change(h)
		if got, err := get(h, works, mark); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// What cannot be read on one fork does not hide the others, and is said.
func TestPushedGoesOn(t *testing.T) {
	const tool, project = "/repos/The-Bot/tool/git/matching-refs/heads/bot/dev-a1", "/repos/The-Bot/project/git/matching-refs/heads/bot/dev-a1"
	work := []Branch{{"The-Bot/project", mark + "work"}}
	for name, c := range map[string]struct {
		change func(*hub)
		want   []Branch
		unseen string
		fails  bool
	}{
		"a fork that is blocked":     {func(h *hub) { h.status[tool] = 451 }, work, "The-Bot/tool", false},
		"an answer that is not read": {func(h *hub) { h.answers[tool] = "x" }, work, "The-Bot/tool", false},
		"the token is refused":       {func(h *hub) { h.status[tool] = 401 }, nil, "", true},
		"a branch with a strange name": {func(h *hub) {
			h.answers[tool] = `[{"ref":"refs/heads/bot/dev-a1/a b"},{"ref":"refs/heads/bot/dev-a1/c"}]`
		}, []Branch{{"The-Bot/tool", mark + "c"}, work[0]}, `"bot/dev-a1/a b"`, false},
	} {
		h := forks() // tool is read first
		h.answers[project] = `[{"ref":"refs/heads/bot/dev-a1/work"}]`
		c.change(h)
		got, unseen, err := held.Pushed(t.Context(), &http.Client{Transport: h}, works, mark)
		if (err != nil) != c.fails || !slices.Equal(got, c.want) || (unseen != nil) != (c.unseen != "") || unseen != nil && !strings.Contains(unseen.Error(), c.unseen) {
			t.Errorf("%s: %+v, %v, %v", name, got, unseen, err)
		}
	}

	ctx, end := context.WithCancel(t.Context())
	h := &ending{hub: forks(), at: tool, end: end}
	if _, _, err := held.Pushed(ctx, &http.Client{Transport: h}, works, mark); !errors.Is(err, context.Canceled) || h.after != 0 {
		t.Errorf("interrupted: %v, then %d requests", err, h.after)
	}
}

// ending is a hub whose reader is interrupted at a path.
type ending struct {
	*hub
	at    string
	end   func()
	after int
}

func (e *ending) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Context().Err() != nil {
		e.after++
	}
	if r.URL.Path == e.at {
		e.end()
		return nil, r.Context().Err()
	}
	return e.hub.RoundTrip(r)
}

// written answers reads as a hub, each write with a status, and keeps what was asked.
type written struct {
	*hub
	asked  []string
	status map[string]int
}

func (w *written) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet {
		return w.hub.RoundTrip(r)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || r.Header.Get("Authorization") != "Bearer "+works || r.URL.Host != apiHost {
		return nil, errors.New("not a write of the bot")
	}
	w.asked = append(w.asked, strings.TrimSpace(r.Method+" "+r.URL.EscapedPath()+" "+string(body)))
	return &http.Response{StatusCode: w.status[r.Method], Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

func TestDelete(t *testing.T) {
	const (
		pulls   = "/repos/owner/project/pulls?state=open&per_page=100&head=the-bot%3Abot%2Fdev-a1%2Fa%23b"
		closing = `PATCH /repos/owner/project/pulls/7 {"state":"closed"}`
		gone    = "DELETE /repos/The-Bot/project/git/refs/heads/bot/dev-a1/a%23b"
	)
	pull := func(number, login, ref, fork string) string {
		return `{"number":` + number + `,"user":{"login":"` + login + `"},"head":{"ref":"` + ref + `","repo":{"full_name":"` + fork + `"}}}`
	}
	b := Branch{"The-Bot/project", mark + "a#b"}
	for name, c := range map[string]struct {
		patch, del int
		change     func(*hub)
		asked      []string
		fails      bool
		says       string
	}{
		"deleted":                      {200, 204, func(*hub) {}, []string{closing, gone}, false, "pull/8, which somebody else opened"},
		"gone meanwhile":               {200, 422, func(*hub) {}, []string{closing, gone}, false, "closing https://github.com/owner/project/pull/7"},
		"refused":                      {200, 403, func(*hub) {}, []string{closing, gone}, true, ""},
		"a pull request stays":         {403, 204, func(*hub) {}, []string{closing, gone}, false, "not closed first, GitHub should close it with its branch, look at it: https://github.com/owner/project/pull/7"},
		"a fork of nothing":            {200, 204, func(h *hub) { h.answers["/repos/The-Bot/project"] = `{"full_name":"The-Bot/project"}` }, []string{gone}, false, "are not looked for"},
		"a parent with a strange name": {200, 204, func(h *hub) { h.answers["/repos/The-Bot/project"] = `{"parent":{"full_name":"../user"}}` }, []string{gone}, false, "are not looked for"},
		"pull requests not read":       {200, 204, func(h *hub) { h.status[pulls] = 404 }, []string{gone}, false, "were not looked for"},
		"no network":                   {200, 204, func(h *hub) { h.down = true }, nil, true, ""},
	} {
		w := &written{hub: forks(), status: map[string]int{http.MethodPatch: c.patch, http.MethodDelete: c.del}}
		w.answers[pulls] = "[" + strings.Join([]string{
			pull("7", "The-Bot", b.Name, b.Fork), pull("8", "owner", b.Name, b.Fork), pull("9", "The-Bot", "bot/dev-b2/work", b.Fork), pull("10", "The-Bot", b.Name, "other/project"),
			`{"number":11,"user":{"login":"The-Bot"},"head":{"ref":"bot/dev-a1/a#b","repo":null}}`,
		}, ",") + "]"
		c.change(w.hub)
		said := ""
		err := held.Delete(t.Context(), &http.Client{Transport: w}, works, b, func(text string) { said += text + "\n" })
		if (err != nil) != c.fails || !slices.Equal(w.asked, c.asked) || !strings.Contains(said, c.says) || strings.Contains(said, "pull/9") || strings.Contains(said, "pull/1") {
			t.Errorf("%s: %v, %q, %q", name, err, w.asked, said)
		}
	}
}

func TestSame(t *testing.T) {
	i := &Identity{Bot: "The-Bot", ID: 123}
	var unfit *UnfitError
	if i.Same(&Identity{}) != nil || i.Same(&Identity{Bot: "Old-Name", ID: 123}) != nil || !errors.As(i.Same(&Identity{Bot: "other", ID: 5}), &unfit) {
		t.Error("an account is not told from another one")
	}
}
