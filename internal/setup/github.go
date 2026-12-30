package setup

import (
	"context"
	_ "embed" // the script
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/gate"
	"github.com/Leynere/keyless-agent-vm/internal/identity/github"
	"github.com/Leynere/keyless-agent-vm/internal/vault"
)

// The checksums that GitHub publishes for github.GhVersion, on Linux.
const (
	ghSumX64   = "09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e"
	ghSumArm64 = "46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02"
)

//go:embed github.sh
var gh string

// Tokens is where the GitHub identity of a VM is held.
type Tokens interface {
	GitHub(vm string) (*github.Identity, error)
	KeepGitHub(vm string, i *github.Identity) error
}

const soon = 7 * 24 * time.Hour // before the end of a token, for its owner to make another one

// again is how often what failed for another reason than the token is tried again, while its owner is waited for.
var again = 30 * time.Second

// revoking is how long destroy waits for its owner to revoke each token.
var revoking = 15 * time.Minute

// GitHub has the sandbox hold a token that works and opens no more than it needs, and asks its owner for one otherwise. A new
// one in the hand-over folder replaces the one in use. It comes before the proxy, which starts with it.
//
// With no config, it asks for nothing, and only forgets a token that GitHub refuses: with it, not even a public repo is read.
func (s *Setup) GitHub(ctx context.Context, vm string, c *config.Sandbox) error {
	held, err := s.Tokens.GitHub(vm)
	if err != nil {
		return err
	}
	if c == nil {
		return s.forget(ctx, vm, held)
	}
	var want github.Want
	if c.Identities.GitHub != nil {
		want = gate.Wanted(c.Identities.GitHub)
	}
	if err := held.Keeps(want); err != nil {
		return fmt.Errorf("identities.github: %w", err)
	}
	if c.Identities.GitHub == nil {
		return nil
	}
	if held == nil {
		held = &github.Identity{}
	}
	var known []github.Repo // whose settings its owner was asked to look at
	if held.Private {
		known = held.Upstreams
	}
	fresh := held.Token() == "" // no token to go on with later: whatever fails, its owner is waited for, and the one given is not lost
	from := s.handOver(vm)
	var next time.Time
	told := ""
	for start := true; ; start = false {
		given, err := s.takeToken(vm, from, held)
		if err != nil {
			return err
		}
		if start || given || !next.IsZero() && time.Now().After(next) {
			t, err := s.tryTokens(ctx, vm, held, want)
			if err != nil {
				return fmt.Errorf("the GitHub identity: %w", err)
			}
			if t.done {
				s.sayToken(held, t, from.path)
				switch {
				case want.Own:
					return s.sayTargets(ctx, held, want)
				case want.Private:
					s.askSettings(held.Upstreams, known)
				}
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if t.failed != nil && !fresh {
				s.Say(t.why)
				return fmt.Errorf("the GitHub identity: %w", t.failed)
			}
			// A proxy that runs since before still adds the token that was in use.
			if err := s.Close(ctx, vm); err != nil {
				return err
			}
			fresh, next = true, time.Time{}
			text := askToken(want, short(vm), from.path)
			if t.failed != nil {
				next = time.Now().Add(again)
				text = fmt.Sprintf("It is tried again every %v, or as soon as another token is in %s. If the config is what is wrong, stop this command.", again, from.path)
			}
			if t.why != "" { // last: above the long text, it was not seen (docs/evidence/2026-12-30-own-account-run.md)
				text += "\n\n" + strings.TrimSpace(t.why)
			}
			if start || given || text != told {
				s.Say(text)
				told = text
			}
		}
		if err := pause(ctx); err != nil {
			return err
		}
	}
}

// askToken says how to make the token.
func askToken(want github.Want, name, path string) string {
	who, how := "the bot", "Leave "+want.Scope()+" alone ticked, choose when it expires"
	if want.Own {
		who = "yourself"
		how = "Under \"Repository access\", choose \"Only select repositories\", and these alone: " + strings.Join(want.Upstreams, ", ") +
			". Leave the rights as they are, Contents, Issues and Pull requests: above all, add neither Workflows nor Administration"
	}
	return fmt.Sprintf("This sandbox needs a GitHub token, and has no network until then. In the browser of your own account, signed in to GitHub as %s, open\n\n%s\n\n"+
		"%s, then save the token alone in %s. It is read, then deleted from there.", who, want.TokenPage(name, ownDays), how, path)
}

// ownDays is when a token of its owner's account ends, if they do not choose.
const ownDays = 30

// sayTargets tells an owner where the pull requests go, and where the agent's code can run outside the sandbox: what is there
// already is not kept from it.
func (s *Setup) sayTargets(ctx context.Context, held *github.Identity, want github.Want) error {
	all, err := held.Targets(ctx, s.Client, want)
	if err != nil {
		return fmt.Errorf("the branches and the workflows of the repos: %w", err)
	}
	into, links := "The pull requests of this sandbox go into these branches only:", ""
	for _, one := range all {
		into += "\n  " + one.Repo + ": " + strings.Join(one.Into, ", ")
		for _, name := range one.Workflows {
			links += "\n  https://github.com/" + one.Repo + "/tree/" + (&url.URL{Path: name}).EscapedPath() + "/.github/workflows"
		}
	}
	s.Say(into)
	if links != "" {
		s.Say("These repos have workflows. One that starts on a push, or on a draft pull request, runs what the agent wrote, with open internet, the secrets that it names and a token of GitHub's: with write, that code can push to main without the proxy. So check that the token only reads, on each repo's page Settings, Actions, General, under \"Workflow permissions\", and that no such workflow asks for more. One that starts on a comment or an issue, and an App that obeys them, takes the agent for you. Look at when each one starts:" + links)
	}
	return nil
}

// askSettings has an owner look at what the bot's token cannot read (docs/adr/0003-github-identity.md, "Private repos").
func (s *Setup) askSettings(upstreams, known []github.Repo) {
	text := "These repos are private, and GitHub does not let the bot read how they run the workflows of its pull requests. As their owner, check on each page, " +
		"under \"Fork pull request workflows\", that an approval is required, and that no write token and no secret is sent. Without that, the agent's code could run there with open internet, or push to main:"
	ask := false
	for _, up := range upstreams {
		if !slices.Contains(known, up) {
			text += "\n  https://github.com/" + up.Name + "/settings/actions"
			ask = true
		}
	}
	if ask {
		s.Say(text)
	}
}

func (s *Setup) forget(ctx context.Context, vm string, held *github.Identity) error {
	if held.Token() == "" {
		return nil
	}
	if gone, err := github.Revoked(ctx, s.Client, held.Token()); err != nil || !gone {
		return nil //nolint:nilerr // it is kept, and what needs GitHub says that it does not answer
	}
	held.Drop(held.Token())
	if held.Private {
		s.Say("GitHub refuses this sandbox's token, so nobody can look from here at what it pushed to its private repos: its commits count as not pushed. To have them looked at, run start with a new token first")
	}
	return s.Tokens.KeepGitHub(vm, held)
}

func short(vm string) string { return strings.TrimPrefix(vm, "kav-") }

func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(often):
		return nil
	}
}

// tokenFile is where the owner of a sandbox hands its token over.
type tokenFile struct {
	path string
	odd  string // what it held the last time, and that is no token: it may not be whole yet
	said bool
}

func (s *Setup) handOver(vm string) *tokenFile {
	name := short(vm)
	return &tokenFile{path: filepath.Join(s.Handover, "github-"+name[:max(0, strings.LastIndex(name, "-"))]+".txt")}
}

// takeToken takes the token that its owner handed over, if there is one. It is held before its file goes, and before it is
// tried: destroy has them all revoked, one that is of no use too.
func (s *Setup) takeToken(vm string, from *tokenFile, held *github.Identity) (bool, error) {
	read, opened := "", false
	token, ok, err := handedOver(from.path, func(text string) (string, bool) {
		read, opened = text, true
		return github.ReadToken(text)
	})
	if err != nil {
		return false, err
	}
	if !ok {
		what := " does not hold a GitHub token alone: save the token there, and nothing else"
		if _, err := os.Lstat(from.path); !opened && !errors.Is(err, fs.ErrNotExist) {
			read, what = "closed", " cannot be read by this account: delete it, then save the token in a new file there. One that is moved there keeps its access rules"
		}
		if strings.TrimSpace(read) != "" && read == from.odd && !from.said {
			s.Say(from.path + what)
			from.said = true
		}
		from.odd = read
		return false, nil
	}
	held.Tokens = append(slices.DeleteFunc(held.Tokens, func(old string) bool { return old == token }), token)
	if err := s.Tokens.KeepGitHub(vm, held); err != nil {
		return false, err
	}
	return true, taken(from.path)
}

// tried is what came of a look at the tokens that are held.
type tried struct {
	done   bool   // one works and fits
	why    string // those looked at before it do not
	failed error  // what kept some from being looked at whole
	later  int    // how many
}

// tryTokens finds one that works and that fits, the last one first, and forgets those that GitHub refuses.
func (s *Setup) tryTokens(ctx context.Context, vm string, held *github.Identity, want github.Want) (t tried, err error) {
	for _, token := range slices.Backward(slices.Clone(held.Tokens)) {
		if t.done {
			if gone, err := github.Revoked(ctx, s.Client, token); err == nil && gone {
				held.Drop(token)
			}
			continue
		}
		now, err := github.Check(ctx, s.Client, token, want)
		if err == nil {
			err = now.Same(held)
		}
		var unfit *github.UnfitError
		switch {
		case errors.As(err, &unfit):
			t.why += "A GitHub token of this sandbox is not one for it: " + unfit.Error() + ". Revoke it.\n\n"
			if held.InUse == token {
				held.InUse = ""
			}
		case errors.Is(err, github.ErrRefused):
			t.why += "GitHub refuses a token of this sandbox: it was revoked, or its time is over.\n\n"
			held.Drop(token)
		case err != nil: // one before it can be of another account, and work
			t.failed = errors.Join(t.failed, err)
			t.later++
			t.why += "A GitHub token of this sandbox cannot be used now, and is kept: " + err.Error() + "\n\n"
		default:
			now.Tokens = held.Tokens
			*held, t.done = *now, true
		}
		if err := s.Tokens.KeepGitHub(vm, held); err != nil {
			return t, err
		}
	}
	if t.done {
		return t, s.Tokens.KeepGitHub(vm, held)
	}
	return t, nil
}

func (s *Setup) sayToken(held *github.Identity, t tried, path string) {
	text := fmt.Sprintf("%sGitHub: %s, with a token that ends on %s", t.why, held.Bot, held.Expires.Local().Format("2006-01-02"))
	if time.Until(held.Expires) < soon {
		text += fmt.Sprintf(". To replace it, make another one, save it alone in %s, and run start again", path)
	}
	if t.later > 0 {
		text += ". Run start again to try the one that could not be used"
	}
	if others := len(held.Tokens) - 1 - t.later; others > 0 {
		text += fmt.Sprintf(". %d more of this sandbox still work: revoke them on %s", others, held.Page())
	}
	s.Say(text)
}

// Revoke waits until GitHub refuses every token that was handed over for a VM: only their owner can revoke them. With force, it
// looks once, and says how many still work.
func (s *Setup) Revoke(ctx context.Context, vm string, force bool) error {
	held, err := s.Tokens.GitHub(vm)
	if errors.Is(err, vault.ErrNone) {
		return fmt.Errorf("what this sandbox held cannot be read any more: check that no token named %s is left on https://github.com/settings/tokens, on https://github.com/settings/personal-access-tokens for one of your own account, nor in %s, then destroy with --force. The settings of the bot's forks are not looked at either", short(vm), s.handOver(vm).path)
	}
	if err != nil {
		return fmt.Errorf("%w. The settings of the bot's forks are not looked at either", err)
	}
	if held == nil {
		held = &github.Identity{}
	}
	// One that was never tried counts too.
	from := s.handOver(vm)
	given, err := s.takeToken(vm, from, held)
	failed := s.dropRefused(ctx, vm, held)
	s.lookAtForks(ctx, held)
	if err != nil {
		return err
	}
	if given {
		s.Say("The token in " + from.path + " counts as this sandbox's, and is to be revoked too. For a new sandbox, wait until create asks for one")
	}
	if strings.TrimSpace(from.odd) != "" {
		return fmt.Errorf("%s cannot be read, or holds something else than a GitHub token alone: revoke the token that may be in it, delete the file, then go on", from.path)
	}
	if force && len(held.Tokens) > 0 {
		return errors.Join(fmt.Errorf("%d left of the tokens named %s", len(held.Tokens), short(vm)), failed)
	}
	if failed != nil {
		return failed
	}
	for len(held.Tokens) > 0 {
		s.Say(fmt.Sprintf("Revoke the GitHub tokens named %s, signed in to GitHub as the account that made them: %s\n%d left. This goes on once GitHub refuses them, and stops after %v without a change: destroy can be run again. With --force, it does not wait, and they still work.", short(vm), held.Page(), len(held.Tokens), revoking))
		if err := s.nextRefused(ctx, vm, held); err != nil {
			return err
		}
	}
	return nil
}

// working is the token to end the work with.
func working(held *github.Identity) string {
	if held.Token() != "" || len(held.Tokens) == 0 {
		return held.Token()
	}
	return held.Tokens[len(held.Tokens)-1]
}

// lookAtForks tells the owner of a sandbox what would outlast its tokens, while they can still be used to read it. No sandbox
// can add any of it through the proxy, so this says more of the proxy, or of the bot's account, than of this sandbox.
func (s *Setup) lookAtForks(ctx context.Context, held *github.Identity) {
	if held.Bot == "" || held.Own { // no token was ever in use, or it could not read any of it
		return
	}
	ctx, end := context.WithTimeout(ctx, time.Minute)
	defer end()
	found, unread, err := []string(nil), []string(nil), github.ErrRefused
	if token := working(held); token != "" {
		found, unread, err = held.Outlasts(ctx, s.Client, token)
	}
	switch {
	case err != nil:
		s.Say("The settings of the bot's forks were not read (" + err.Error() + "): look there for deploy keys, webhooks, collaborators and invitations that you did not add")
	case len(found) == 0 && len(unread) == 0:
		s.Say("The bot's forks: no deploy key, webhook, collaborator or invitation, and GitHub shows no run of a workflow")
	}
	if len(found) > 0 {
		s.Say("WARNING: on the bot's forks, this goes on without a token:\n  " + strings.Join(found, "\n  ") + "\nSigned in to GitHub as the bot, remove what you did not add yourself")
	}
	if len(unread) > 0 {
		s.Say("On the bot's forks, this could not be read, so look at it yourself:\n  " + strings.Join(unread, "\n  "))
	}
}

const (
	looks  = 5 // GitHub can take a moment to show what was deleted
	inARow = 3 // failures
)

// Purge deletes the branches that a sandbox pushed, and closes their pull requests, after it said which. The sandbox must be
// stopped, or it can push them again. With no token that works, it only looks, as anybody can. It calls taking before it takes
// one that is handed over, for destroy to have it revoked.
func (s *Setup) Purge(ctx context.Context, vm string, taking func() error) error {
	branches := gate.Branches(vm)
	held, err := s.Tokens.GitHub(vm)
	if err != nil {
		return fmt.Errorf("the token to delete the branches %s* with: %w", branches, err)
	}
	if held == nil || held.Bot == "" { // it never had GitHub
		return nil
	}
	where, whose := "the bot's forks", "the bot"
	if held.Own {
		names := make([]string, len(held.Forks))
		for i, r := range held.Forks {
			names[i] = r.Name
		}
		where, whose = "the repos of its config: "+strings.Join(names, ", "), "your account, for these repos,"
	}
	if err := taking(); err != nil {
		return err
	}
	from := s.handOver(vm)
	given, err := s.takeToken(vm, from, held)
	if err != nil {
		return err
	}
	if given {
		s.Say("The token in " + from.path + " counts as this sandbox's, and is to be revoked too")
	}
	failed := s.dropRefused(ctx, vm, held)
	token := working(held)
	for look := 1; ; look++ {
		left, unseen, err := held.Pushed(ctx, s.Client, token, branches)
		if err != nil {
			return errors.Join(err, failed)
		}
		if len(left) == 0 {
			if unseen != nil {
				return fmt.Errorf("nothing else is left on %s, but look at this yourself:\n%w", where, unseen)
			}
			s.Say("GitHub: no branch " + branches + "* is left on " + where)
			return nil
		}
		text := fmt.Sprintf("GitHub: %d branch(es) of this sandbox to delete:", len(left))
		for _, b := range left {
			text += "\n  " + b.String()
		}
		s.Say(text)
		if token == "" {
			return errors.Join(fmt.Errorf("no token of this sandbox works any more to delete them with: save a new one of %s alone in %s, or delete them yourself, then go on", whose, from.path), unseen)
		}
		if look == looks {
			return errors.Join(errors.New("GitHub still shows them"), unseen)
		}
		row := 0
		var kept error
		for _, b := range left { // one that stays does not keep the others, but GitHub may want fewer requests: the next run goes on from there
			if err := held.Delete(ctx, s.Client, token, b, s.Say); err != nil {
				kept = errors.Join(kept, fmt.Errorf("%s: %w", b, err))
				if row++; row == inARow || ctx.Err() != nil {
					break
				}
				continue
			}
			row = 0
		}
		if kept != nil {
			return errors.Join(kept, unseen)
		}
		if err := pause(ctx); err != nil {
			return err
		}
	}
}

// nextRefused waits until GitHub refuses one more token. It asks many times: an answer that fails is no reason to give up.
func (s *Setup) nextRefused(ctx context.Context, vm string, held *github.Identity) error {
	ctx, end := context.WithTimeout(ctx, revoking)
	defer end()
	var last error
	for before := len(held.Tokens); len(held.Tokens) == before; {
		if err := pause(ctx); err != nil {
			return fmt.Errorf("GitHub still takes a token of this sandbox: %w", errors.Join(err, last))
		}
		if err := s.dropRefused(ctx, vm, held); ctx.Err() == nil {
			last = err
		}
	}
	return nil
}

// dropRefused looks once at each token. One that GitHub gives no answer for does not keep it from the others.
func (s *Setup) dropRefused(ctx context.Context, vm string, held *github.Identity) (failed error) {
	for _, token := range slices.Clone(held.Tokens) {
		gone, err := github.Revoked(ctx, s.Client, token)
		failed = errors.Join(failed, err)
		if err == nil && gone {
			held.Drop(token)
			if err := s.Tokens.KeepGitHub(vm, held); err != nil {
				return err
			}
		}
	}
	return failed
}

// hub sets git and gh up in the VM.
func (s *Setup) hub(ctx context.Context, vm string, held *github.Identity) error {
	s.Say("gh " + github.GhVersion + ": installed if it is not there yet")
	address := strconv.FormatInt(held.ID, 10) + "+" + held.Bot + "@users.noreply.github.com"
	if err := s.run(vm).Script(ctx, nil, gh, github.GhVersion, ghSumX64, ghSumArm64, held.Bot, address); err != nil {
		return fmt.Errorf("gh is not set up: %w", err)
	}
	return nil
}

// hubRules are what the agents are told of GitHub.
func hubRules(say func(string, ...any), held *github.Identity, branches string, bases map[string][]string) {
	say("\n## GitHub\n")
	if held.Own {
		ownRules(say, held, branches, bases)
		return
	}
	if held.Private {
		say("You are `%s`, who can only read the repos you work on. They are private: their code and what they say go nowhere else. `git` and `gh` are set up.\n", held.Bot)
	} else {
		say("You are `%s`, with no role on the repos you work on. `git` and `gh` are set up.\n", held.Bot)
	}
	for i, up := range held.Upstreams {
		say("- `%s`: work from its `main`, push to its fork `%s`.", up.Name, held.Forks[i].Name)
	}
	say("- In each clone, add the fork as a remote, `git remote add fork https://github.com/<fork>.git`: work that is on no remote counts as lost when this sandbox is destroyed.")
	say("- Push only branches named `%s<topic>`, with `git push fork HEAD:refs/heads/%s<topic>`. Never continue a branch that this sandbox did not make.", branches, branches)
	say("- Open a pull request with `gh pr create --repo <upstream> --head %s:%s<topic>`.", held.Bot, branches)
	say("- The other writes go through the REST API: `gh api repos/<upstream>/issues/<number>/comments -f body=…`, on your own pull requests only.")
	say("- `gh pr view` needs `--json` and the fields you want, without `reviewRequests`: the token may not read teams.")
	if held.Private {
		say("- The workflows of your pull requests start once I approve them.")
		say("- On GitHub, only the repos of this sandbox are read, but for GraphQL's queries. For the next page of a list, use `?page=2`: `gh api --paginate` is refused.")
		say("- In what GitHub's API answers, the token in a link is taken out, in the text of a file or of a diff too: `git` gives them as they are.")
		say("- There is no web search here, and no question that gives an image or a document by its address: send the file.")
	}
	say("- When a push is refused because of a workflow file that you did not change, the fork is behind: stop, and ask me to sync it.")
}

// ownRules are hubRules with the account of the sandbox's owner.
func ownRules(say func(string, ...any), held *github.Identity, branches string, bases map[string][]string) {
	say("You write on GitHub with my own account, `%s`: what you send there is under my name. These repos are private: their code and what they say go nowhere else. `git` and `gh` are set up.\n", held.Bot)
	for _, up := range held.Upstreams {
		into := "its default branch"
		for name, all := range bases {
			if strings.EqualFold(name, up.Name) {
				into = "`" + strings.Join(all, "` or `") + "`"
			}
		}
		say("- `%s`: pull requests go into %s only. Start your branch from the one that it goes into.", up.Name, into)
	}
	say("- Push only branches named `%s<topic>`, to the repo itself: `git push origin HEAD:refs/heads/%s<topic>`. Do not continue a branch that this sandbox did not make, unless I ask for it. Work that is on no remote counts as lost when this sandbox is destroyed.", branches, branches)
	say("- Open a pull request as a draft: `gh pr create --draft --repo <repo> --base <branch> --head %s<topic>`. I mark it ready and merge it. Once it is ready, its branch and its text do not change any more: ask me to turn it back into a draft.", branches)
	say("- Nothing you push changes the `.github` folder: the last commit of a branch has the one of the branch that its pull request goes into, as it is now. When that one changed, merge it into yours. For a change there, give me the text of the file.")
	say("- The other writes go through the REST API. To comment: `gh api repos/<repo>/issues/<number>/comments -f body=…`. To create an issue: `gh api repos/<repo>/issues -f title=… -f body=…`. To edit one: `gh api -X PATCH repos/<repo>/issues/<number>`, with `title`, `body` or, for an issue only, `state`. Never a label.")
	say("- `gh pr view` needs `--json` and the fields you want, without `reviewRequests` nor `statusCheckRollup`: the token reads neither teams nor checks.")
	say("- On GitHub, only the repos of this sandbox are read, but for GraphQL's queries. For the next page of a list, use `?page=2`: `gh api --paginate` is refused.")
	say("- In what GitHub's API answers, the token in a link is taken out, in the text of a file or of a diff too: `git` gives them as they are.")
	say("- There is no web search here, and no question that gives an image or a document by its address: send the file.")
}
