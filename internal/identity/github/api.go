package github

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

// passed are the headers of GitHub's API that no rule needs to look at. Not X-HTTP-Method-Override, which would make of a
// request another one than the proxy read.
var passed = []string{"Graphql-Features", "Time-Zone", "X-Github-Api-Version"}

var errWrite = errors.New("this is not a write that this sandbox may do on GitHub: it can push its own branches with git, open a pull request from them " +
	"on an upstream (POST /repos/<upstream>/pulls), comment on its own pull requests there (POST /repos/<upstream>/issues/<number>/comments), " +
	"and edit or delete its own comments")

var errOwnWrite = errors.New("this is not a write that this sandbox may do on GitHub: it can push its own branches with git, open a draft pull request from them " +
	"(POST /repos/<repo>/pulls), comment (POST /repos/<repo>/issues/<number>/comments), edit a comment, and create or edit an issue " +
	"(POST /repos/<repo>/issues, PATCH /repos/<repo>/issues/<number>). Merging, marking ready, reviews, labels, tags and releases are mine")

func (g *rules) errWrite() error {
	if g.Own {
		return errOwnWrite
	}
	return errWrite
}

// The writes, as their paths read them.
type write int

const (
	none write = iota
	graph
	pull
	comment
	edit   // of a comment
	remove // of a comment
	issue  // a new one
	change // of an issue, or of a pull request's text
)

// writeOf says which write of the list a request is, and on which repo and which pull request or comment.
func writeOf(r *http.Request) (w write, repo, id string) {
	s := segments(r.URL)
	if len(s) == 1 && s[0] == "graphql" && r.Method == http.MethodPost {
		return graph, "", ""
	}
	if len(s) < 4 || s[0] != "repos" {
		return none, "", ""
	}
	repo = s[1] + "/" + s[2]
	switch rest := s[3:]; {
	case r.Method == http.MethodPost && len(rest) == 1 && rest[0] == "pulls":
		return pull, repo, ""
	case r.Method == http.MethodPost && len(rest) == 3 && rest[0] == "issues" && number.MatchString(rest[1]) && rest[2] == "comments":
		return comment, repo, rest[1]
	case r.Method == http.MethodPost && len(rest) == 1 && rest[0] == "issues":
		return issue, repo, ""
	case r.Method == http.MethodPatch && len(rest) == 2 && rest[0] == "issues" && number.MatchString(rest[1]):
		return change, repo, rest[1]
	case len(rest) == 3 && rest[0] == "issues" && rest[1] == "comments" && number.MatchString(rest[2]):
		switch r.Method {
		case http.MethodPatch:
			return edit, repo, rest[2]
		case http.MethodDelete:
			return remove, repo, rest[2]
		}
	}
	return none, "", ""
}

func (g *rules) admitAPI(r *http.Request) error {
	if err := g.still(r.Context()); err != nil {
		return err
	}
	if g.Private { // or its answer could not be read, or only from the middle of a login
		r.Header.Set("Accept-Encoding", "identity")
		r.Header.Del("Range")
	}
	proxy.KeepHeaders(r, func(name string) bool { return slices.Contains(passed, name) })
	r.URL.RawQuery = withoutLogin(r.URL.RawQuery)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if err := proxy.AdmitRead(r); err != nil {
			return err
		}
		if g.Private && !g.within(segments(r.URL)) {
			return errElsewhere
		}
		if kind := strings.ToLower(strings.Join(r.Header["Accept"], ",")); g.Private && (strings.Contains(kind, "html") || strings.Contains(kind, "full")) {
			return errors.New("this sandbox works on private repos, so GitHub's API does not answer in HTML: its links can hold logins")
		}
		if g.tied(r) {
			g.signAPI(r)
		}
		return nil
	}
	what, repo, id := writeOf(r)
	if what == none || what != graph && !g.upstream(repo) || (what == issue || what == change) && !g.Own {
		return g.errWrite()
	}
	if what == remove && g.Own { // it cannot tell its comments from its owner's, and GitHub keeps nothing of one that is deleted
		return errors.New("this sandbox deletes no comment: edit it")
	}
	if r.URL.RawQuery != "" {
		return errors.New("a write has nothing after the ? of its URL: put it in the body")
	}
	var own bool
	var err error
	switch {
	case g.Own: // all that is in its repos is its owner's, and so its own
	case what == comment:
		if own, err = g.ownPull(r.Context(), repo, id); err == nil && !own {
			return errors.New("this sandbox comments only on the pull requests that its own account opened")
		}
	case what == edit, what == remove:
		if own, err = g.ownComment(r.Context(), repo, id); err == nil && !own {
			return errors.New("this sandbox edits and deletes only the comments of its own account")
		}
	}
	if err != nil {
		return err
	}
	if kind, _, wrong := mime.ParseMediaType(r.Header.Get("Content-Type")); what != remove && (wrong != nil || kind != "application/json") {
		return errors.New("a write to GitHub's API is JSON, and says so: Content-Type: application/json")
	}
	g.signAPI(r)
	return nil
}

// within says whether a path is one of a repo of the sandbox, or tells of its account only.
func (g *rules) within(s []string) bool {
	switch {
	case s == nil:
		return false
	case len(s) == 0, len(s) == 1 && (s[0] == "user" || s[0] == "rate_limit"):
		return true
	}
	return len(s) > 2 && s[0] == "repos" && g.listed(s[1]+"/"+s[2])
}

// tied says whether a read gets the token: on a repo of the sandbox, where it tells nothing of other repos, and for the
// releases of a public repo, which tools look up. Any other read leaves without it, so only what is public answers.
func (g *rules) tied(r *http.Request) bool {
	s := segments(r.URL)
	if g.within(s) {
		return true
	}
	if len(s) < 3 || s[0] != "repos" {
		return false
	}
	repo, rest := s[1]+"/"+s[2], s[3:]
	releases := len(rest) > 0 && (rest[0] == "releases" || rest[0] == "tags") ||
		len(rest) > 2 && rest[0] == "git" && slices.Contains([]string{"ref", "refs", "matching-refs"}, rest[1]) && rest[2] == "tags"
	if !releases || !repoName.MatchString(repo) {
		return false
	}
	public, _ := g.public(r.Context(), repo) // without an answer, it is read as anybody can
	return public
}

// fields reads a JSON object whose names are all known, each there once. What two readers could take in two ways is
// refused, in the objects it holds too: another case, a name written twice, bytes that are not UTF-8.
func fields(body []byte, known ...string) (map[string]jsontext.Value, error) {
	var all map[string]jsontext.Value
	if err := json.Unmarshal(body, &all); err != nil || all == nil {
		return nil, errors.New("this write is not one JSON object, with each name once")
	}
	for name := range all {
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("this sandbox does not send %q to GitHub there: only %s", name[:min(len(name), 40)], strings.Join(known, ", "))
		}
	}
	return all, nil
}

func text(v jsontext.Value) string {
	var s string
	if json.Unmarshal(v, &s) != nil {
		return ""
	}
	return s
}

func (g *rules) judgeAPI(r *http.Request, body []byte) (string, error) {
	what, repo, _ := writeOf(r)
	switch what {
	case graph:
		return g.judgeGraph(r, body)
	case pull:
		all, err := fields(body, "title", "head", "base", "body", "draft", "maintainer_can_modify")
		if err != nil {
			return "", err
		}
		if !g.ownHead(text(all["head"])) {
			return "", g.errHead()
		}
		if g.Own && string(all["draft"]) != "true" {
			return "", errDraft
		}
		if g.Own {
			if !ownBase(text(all["base"])) {
				return "", errBase
			}
			g.aimPull(r, repo, text(all["head"]), text(all["base"]))
		}
	case issue:
		if _, err := fields(body, "title", "body"); err != nil {
			return "", err
		}
	case change:
		all, err := fields(body, "title", "body", "state", "state_reason")
		if err != nil {
			return "", err
		}
		if len(all["state"])+len(all["state_reason"]) > 0 {
			return aState, nil
		}
	case comment, edit:
		if _, err := fields(body, "body"); err != nil {
			return "", err
		}
	case remove:
		if len(body) > 0 {
			return "", errors.New("a deletion has no body")
		}
	default:
		return "", g.errWrite()
	}
	return "", nil
}

func (g *rules) lastAPI(r *http.Request, asks string) error {
	what, repo, id := writeOf(r)
	if what == graph && strings.HasPrefix(asks, string(ast.Query)) {
		return nil
	}
	opens := g.Own && (what == pull || what == graph) // the only mutation that passes opens a pull request
	if opens {
		if err := g.waitAlone(r.Context()); err != nil {
			return err
		}
	}
	if err := g.stillNow(r.Context()); err != nil {
		return err
	}
	switch {
	case what == change:
		return g.editable(r.Context(), repo, id, asks)
	case opens:
		return g.lastOwnPull(r.Context())
	}
	return nil
}

const maxHeld = 8 << 20 // bytes of an answer that is read whole

const (
	cloneField = `"temp_clone_token"`
	scheme     = "https://"
	blanks     = " \t\r\n\f"
	linkEnds   = `"<>` + blanks
)

// withoutCloneTokens takes out the login that GitHub's API gives with what it says of a private repo: anybody can clone with
// it, for a while. What a sandbox pushed can be in the answer, so each byte is read once or twice, whatever it holds. The same
// goes for withoutLinkTokens.
func withoutCloneTokens(b []byte) []byte {
	clean := make([]byte, 0, len(b))
	for {
		before, after, found := bytes.Cut(b, []byte(cloneField))
		clean = append(clean, before...)
		if !found {
			return clean
		}
		clean, b = append(clean, cloneField[:len(cloneField)-1]...), b[len(before)+len(cloneField)-1:] // its last quote can open the next one
		value, is := bytes.CutPrefix(bytes.TrimLeft(after, blanks), []byte(":"))
		if !is {
			continue
		}
		if value, is = bytes.CutPrefix(bytes.TrimLeft(value, blanks), []byte(`"`)); !is {
			continue
		}
		clean = append(clean, b[:len(b)-len(value)]...)
		end := bytes.IndexByte(value, '"')
		if end < 0 {
			return clean
		}
		b = value[end:]
	}
}

// withoutLinkTokens takes out the logins of the links to GitHub's files, which are the same for a download.
func withoutLinkTokens(b []byte) []byte {
	clean := make([]byte, 0, len(b))
	for {
		before, after, found := bytes.Cut(b, []byte(scheme))
		clean = append(clean, before...)
		if !found {
			return clean
		}
		clean, b = append(clean, scheme...), after
		if !ofFiles(b) { // the rest of this link can hold another one
			continue
		}
		end := bytes.IndexAny(b, linkEnds)
		if end < 0 {
			end = len(b)
		}
		link := b[:end]
		b = b[end:]
		for {
			name, value, is := bytes.Cut(link, []byte("="))
			clean = append(clean, name...)
			if !is {
				break
			}
			clean, link = append(clean, '='), value
			if linkLogin.Match(name[max(0, len(name)-len(`\u0026token`)):]) {
				if end = bytes.IndexAny(value, "&\\"); end < 0 {
					end = len(value)
				}
				link = value[end:]
			}
		}
	}
}

var linkLogin = regexp.MustCompile(`([?&;]|\\u0026)(token|jwt|sig)$`)

// ofFiles says whether what follows the scheme of a link is one of the hosts where GitHub keeps files, and a path.
func ofFiles(link []byte) bool {
	host := link[:min(len(link), 254)] // no name is longer
	end := bytes.IndexAny(host, "/"+linkEnds)
	if end < 0 || host[end] != '/' {
		return false
	}
	host = host[:end]
	return string(host) == "codeload.github.com" || bytes.HasSuffix(host, []byte(".githubusercontent.com")) || bytes.HasSuffix(host, []byte(".blob.core.windows.net"))
}

// withoutTokens takes them out of an answer, whatever its type: the sandbox chooses it. The link to a file of a release is
// kept whole, since it is how one is downloaded.
func (g *rules) withoutTokens(a *http.Response) error {
	if to := a.Header.Get("Location"); to != "" {
		u, err := url.Parse(to)
		if err != nil {
			return errors.New("GitHub sends this request to an address that cannot be read")
		}
		if !slices.Contains([]string{"", apiHost, webHost, Downloads}, u.Host) {
			u.RawQuery = ""
			a.Header.Set("Location", u.String())
		}
	}
	if a.Header.Get("Content-Encoding") != "" {
		return errors.New("this answer of GitHub's is compressed, so it cannot be read before the sandbox gets it")
	}
	select { // they stay in my machine's memory as long as the sandbox takes to read them
	case g.held <- struct{}{}:
	case <-a.Request.Context().Done():
		return a.Request.Context().Err()
	}
	free := sync.OnceFunc(func() { <-g.held })
	body, err := io.ReadAll(io.LimitReader(a.Body, maxHeld+1))
	_ = a.Body.Close()
	switch {
	case err != nil:
		free()
		return errors.New("this answer of GitHub's was cut")
	case len(body) > maxHeld:
		free()
		return fmt.Errorf("this answer of GitHub's is over %d MB, so it cannot be read before the sandbox gets it: use git, or ask for less", maxHeld>>20)
	}
	clean := withoutLinkTokens(withoutCloneTokens(body))
	a.Body = &freed{bytes.NewReader(clean), free}
	if len(body) > 0 { // that of HEAD is the length of another one
		a.ContentLength, a.TransferEncoding = int64(len(clean)), nil
		a.Header.Set("Content-Length", strconv.Itoa(len(clean)))
	}
	return nil
}

// freed gives its place back once it is closed, which the proxy always does.
type freed struct {
	io.Reader
	free func()
}

func (f *freed) Close() error {
	f.free()
	return nil
}

// refusalAPI says why in GitHub's own words, which gh shows.
func refusalAPI(_ *http.Request, _ []byte, why string) (int, string, []byte) {
	b, err := json.Marshal(map[string]string{"message": why})
	if err != nil {
		return 0, "", nil
	}
	return http.StatusForbidden, "application/json; charset=utf-8", b
}

var errDraft = errors.New("this sandbox opens pull requests as drafts only (draft: true, gh pr create --draft): marking one ready is mine")

func (g *rules) errHead() error {
	if g.Own {
		return fmt.Errorf("a pull request comes from a branch of this sandbox: its head is %s<branch>", g.Branches)
	}
	return fmt.Errorf("a pull request comes from a branch of this sandbox: its head is %s:%s<branch>", g.Bot, g.Branches)
}
