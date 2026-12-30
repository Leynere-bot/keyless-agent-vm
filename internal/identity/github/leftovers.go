package github

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// lasting is what gives an access to a repo that does not end with the bot's token. The proxy lets no sandbox add any of it.
var lasting = []struct{ what, read, page string }{
	{"deploy key", "/keys", "/settings/keys"},
	{"webhook", "/hooks", "/settings/hooks"},
	{"collaborator", "/collaborators", "/settings/access"},
	{"invitation to collaborate", "/invitations", "/settings/access"},
}

// Outlasts looks, with a token, for what goes on without it on all the repos of its bot, which are forks: one that the config no
// longer lists may have been pushed to. It gives what it found, and what GitHub did not let it read, each with the page where its
// owner sees it.
func (i *Identity) Outlasts(ctx context.Context, client *http.Client, token string) (found, unread []string, err error) {
	a := newAccount(client, token)
	bot := i.Bot
	forks, missing, err := a.forks(ctx, i)
	if err != nil {
		return nil, nil, err
	}
	for _, fork := range missing {
		unread = append(unread, "all of it: https://"+webHost+"/"+fork+", which is no more among the bot's repos")
	}
	for _, fork := range forks {
		at := func(page string) string { return ": https://" + webHost + "/" + fork + page }
		for _, l := range lasting {
			var all []user
			if _, err := a.read(ctx, "/repos/"+fork+l.read+"?per_page="+strconv.Itoa(perPage), &all); err != nil {
				unread = append(unread, l.what+"s"+at(l.page))
				continue
			}
			n := 0
			for _, one := range all {
				if l.what != "collaborator" || !strings.EqualFold(one.Login, bot) {
					n++
				}
			}
			if n > 0 { // their names are not shown: whoever added them chose them
				found = append(found, fmt.Sprintf("%d %s(s)%s", n, l.what, at(l.page)))
			}
		}
		// Whether Actions are on cannot be read: GitHub asks for a wider token, says yes of a fork where they never were, and
		// lists the workflows of one that was only synced. That one ran is public.
		var runs struct {
			Total *int64 `json:"total_count"`
		}
		if _, err := a.read(ctx, "/repos/"+fork+"/actions/runs?per_page=1", &runs); err != nil || runs.Total == nil {
			unread = append(unread, "runs of workflows"+at("/actions"))
		} else if *runs.Total > 0 {
			found = append(found, fmt.Sprintf("Actions, with %d run(s) of workflows", *runs.Total)+at("/actions"))
		}
	}
	return found, unread, nil
}

// forks gives the names of the bot's repos, and those of its forks that are not among them any more. It refuses the token of another
// account. With no token, it sees what anybody does.
func (a *account) forks(ctx context.Context, i *Identity) (names, missing []string, err error) {
	from := "/users/" + url.PathEscape(i.Bot) + "/repos"
	if a.token != "" {
		from = "/user/repos"
		var who user
		if _, err := a.read(ctx, "/user", &who); err != nil {
			return nil, nil, err
		}
		if !strings.EqualFold(who.Login, i.Bot) {
			return nil, nil, errors.New("this token is not the bot's")
		}
	}
	if i.Own { // only the repos of the config, among all those of its owner
		for _, r := range i.Forks {
			var one repo
			_, err := a.read(ctx, "/repos/"+r.Name, &one)
			var status *statusError
			switch {
			case err == nil && one.ID == r.ID && strings.EqualFold(one.Name, r.Name):
				names = append(names, one.Name)
			case err == nil, errors.As(err, &status) && (status.status == http.StatusNotFound || status.status == http.StatusMovedPermanently):
				missing = append(missing, r.Name)
			default:
				return nil, nil, err
			}
		}
		return names, missing, nil
	}
	all, err := a.all(ctx, from)
	if err != nil {
		return nil, nil, err
	}
	held := map[string]bool{}
	for _, r := range all {
		if strings.EqualFold(r.Owner.Login, i.Bot) { // GitHub can call one no fork any more, when its upstream is gone
			names = append(names, r.Name)
			held[r.ID], held[strings.ToLower(r.Name)] = true, true // one that was renamed keeps its id
		}
	}
	for _, fork := range i.Forks {
		if (fork.ID == "" || !held[fork.ID]) && !held[strings.ToLower(fork.Name)] {
			missing = append(missing, fork.Name)
		}
	}
	return names, missing, nil
}

// Branch is one that a sandbox pushed.
type Branch struct{ Fork, Name string }

func (b Branch) String() string { return b.Fork + " " + b.Name }

// Pushed finds, on all the repos of the bot, the branches whose names start with this: those of one sandbox. What it could not
// look at does not keep it from the rest, and is in unseen: a fork that is not among them any more, or that GitHub does not let
// it read. With no token, it reads what is public.
func (i *Identity) Pushed(ctx context.Context, client *http.Client, token, branches string) (pushed []Branch, unseen, err error) {
	if !prefix.MatchString(branches) {
		return nil, nil, fmt.Errorf("%q is not what the branches of a sandbox start with", branches)
	}
	a := newAccount(client, token)
	forks, missing, err := a.forks(ctx, i)
	if err != nil {
		return nil, nil, err
	}
	for _, fork := range missing {
		if i.Private && token == "" {
			unseen = errors.Join(unseen, fmt.Errorf("%s is private: without a token that works, nobody can look at it from here", fork))
			continue
		}
		if i.Own {
			unseen = errors.Join(unseen, fmt.Errorf("%s is not there any more, or this token does not see it", fork))
			continue
		}
		unseen = errors.Join(unseen, fmt.Errorf("%s is no more among the bot's repos", fork))
	}
	own := &rules{Access: Access{Branches: branches}}
	for _, fork := range forks {
		var refs []struct {
			Ref string `json:"ref"`
		}
		if _, err := a.read(ctx, "/repos/"+fork+"/git/matching-refs/heads/"+strings.TrimSuffix(branches, "/"), &refs); err != nil {
			if errors.Is(err, ErrRefused) || ctx.Err() != nil { // it is the same for the others
				return nil, nil, err
			}
			unseen = errors.Join(unseen, fmt.Errorf("the branches of %s were not read: %w", fork, err))
			continue
		}
		for _, r := range refs {
			name := strings.TrimPrefix(r.Ref, "refs/heads/")
			if !strings.HasPrefix(name, branches) {
				continue // of a sandbox whose id only starts in the same way
			}
			if !own.ownBranch(name) {
				unseen = errors.Join(unseen, fmt.Errorf("%s has a branch of this sandbox whose name this version does not read: %q", fork, name))
				continue
			}
			pushed = append(pushed, Branch{fork, name})
		}
	}
	return pushed, unseen, nil
}

// Delete closes the pull requests that the bot opened from a branch, then deletes it: GitHub then closes those that somebody else
// opened from it. It says what it does with them, before. A sandbox can push thousands of branches, so each is looked at in its turn.
// One that is gone meanwhile is no error: Pushed says what is left.
func (i *Identity) Delete(ctx context.Context, client *http.Client, token string, b Branch, say func(string)) error {
	a := newAccount(client, token)
	var whole repo
	if _, err := a.read(ctx, "/repos/"+b.Fork, &whole); err != nil {
		return err
	}
	if i.Own {
		if err := a.closeAll(ctx, i.Bot, b.Fork, b, say); err != nil {
			return err
		}
	} else if whole.Parent == nil || !repoName.MatchString(whole.Parent.Name) {
		say(b.String() + ": GitHub does not say what it is a fork of, so its pull requests are not looked for")
	} else if err := a.closeAll(ctx, i.Bot, whole.Parent.Name, b, say); err != nil {
		return err
	}
	parts := strings.Split(b.Name, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	err := a.write(ctx, http.MethodDelete, "/repos/"+b.Fork+"/git/refs/heads/"+strings.Join(parts, "/"), "", http.StatusNoContent)
	var status *statusError
	if errors.As(err, &status) && status.status == http.StatusUnprocessableEntity {
		return nil
	}
	return err
}

func (a *account) closeAll(ctx context.Context, bot, upstream string, b Branch, say func(string)) error {
	var all []struct {
		Number int64 `json:"number"`
		User   user  `json:"user"`
		Head   struct {
			Ref  string `json:"ref"`
			Repo *repo  `json:"repo"`
		} `json:"head"`
	}
	if _, err := a.read(ctx, "/repos/"+upstream+"/pulls?state=open&per_page="+strconv.Itoa(perPage)+"&head="+url.QueryEscape(bot+":"+b.Name), &all); err != nil {
		var status *statusError
		if !errors.As(err, &status) {
			return err
		}
		say(b.String() + ": its pull requests were not looked for, GitHub closes them with it (" + err.Error() + ")") // the branch can go all the same
		return nil
	}
	for _, p := range all { // GitHub ignores a filter that it does not read, and gives them all
		if p.Number <= 0 || p.Head.Ref != b.Name || p.Head.Repo == nil || !strings.EqualFold(p.Head.Repo.Name, b.Fork) {
			continue
		}
		page := fmt.Sprintf("https://%s/%s/pull/%d", webHost, upstream, p.Number)
		if !strings.EqualFold(p.User.Login, bot) {
			say(page + ", which somebody else opened from this branch, is closed by GitHub with it")
			continue
		}
		say("closing " + page)
		if err := a.write(ctx, http.MethodPatch, fmt.Sprintf("/repos/%s/pulls/%d", upstream, p.Number), `{"state":"closed"}`, http.StatusOK); err != nil {
			// The branch matters more, it can go all the same, and no later look finds this pull request without it.
			say("not closed first, GitHub should close it with its branch, look at it: " + page + " (" + err.Error() + ")")
		}
	}
	return nil
}

func (a *account) write(ctx context.Context, method, path, body string, want int) error {
	r, err := http.NewRequestWithContext(ctx, method, "https://"+apiHost+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	answer, err := a.do(r)
	if err != nil {
		return err
	}
	defer answer.Body.Close() //nolint:errcheck // only read
	said, _ := io.ReadAll(io.LimitReader(answer.Body, 4<<20))
	if answer.StatusCode != want {
		return &statusError{path, answer.StatusCode, bytes.Contains(said, []byte(noRight))}
	}
	return nil
}
