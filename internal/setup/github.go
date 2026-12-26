package setup

import (
	"context"
	_ "embed" // the script
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/identity/github"
	"github.com/Leynere/keyless-agent-vm/internal/vault"
)

// ghVersion is gh's, with the checksums that GitHub publishes for Linux.
const (
	ghVersion  = "2.108.0"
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

// revoking is how long destroy waits for its owner to revoke each token.
var revoking = 15 * time.Minute

// GitHub has the sandbox hold a token that works and opens no more than it needs, and asks its owner for one otherwise. A new
// one in the hand-over folder replaces the one in use. It comes before the proxy, which starts with it.
//
// With no config, it asks for nothing, and only forgets a token that GitHub refuses: with it, not even a public repo is read.
func (s *Setup) GitHub(ctx context.Context, vm string, c *config.Sandbox) error {
	if c != nil && c.Identities.GitHub == nil {
		return nil
	}
	held, err := s.Tokens.GitHub(vm)
	if err != nil {
		return err
	}
	if c == nil {
		return s.forget(ctx, vm, held)
	}
	if held == nil {
		held = &github.Identity{}
	}
	from := s.handOver(vm)
	for first := true; ; first = false {
		given, err := s.takeToken(vm, from, held)
		if err != nil {
			return err
		}
		if first || given {
			done, why, err := s.tryTokens(ctx, vm, held, c.Identities.GitHub)
			if err != nil {
				return fmt.Errorf("the GitHub identity: %w", err)
			}
			if done {
				s.sayToken(held, why, from.path)
				return nil
			}
			s.Say(why + fmt.Sprintf("This sandbox needs a GitHub token. In the browser of your own account, signed in to GitHub as the bot, open\n\n"+
				"https://github.com/settings/tokens/new?description=%s&scopes=%s\n\n"+
				"Leave %s alone ticked, choose when it expires, then save the token alone in %s. It is read, then deleted from there.", url.QueryEscape(short(vm)), github.Scope, github.Scope, from.path))
		}
		if err := pause(ctx); err != nil {
			return err
		}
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
	read := ""
	token, ok, err := handedOver(from.path, func(text string) (string, bool) {
		read = text
		return github.ReadToken(text)
	})
	if err != nil {
		return false, err
	}
	if !ok {
		if strings.TrimSpace(read) != "" && read == from.odd && !from.said {
			s.Say(from.path + " does not hold a GitHub token alone: save the token there, and nothing else")
			from.said = true
		}
		from.odd = read
		return false, nil
	}
	held.Tokens = append(slices.DeleteFunc(held.Tokens, func(old string) bool { return old == token }), token)
	if err := s.Tokens.KeepGitHub(vm, held); err != nil {
		return false, err
	}
	return true, os.Remove(from.path)
}

// tryTokens finds one that works and that fits, the last one first. It says why those before it in this order do not, and
// forgets those that GitHub refuses.
func (s *Setup) tryTokens(ctx context.Context, vm string, held *github.Identity, want *config.GitHub) (done bool, why string, err error) {
	var failed error
	for _, token := range slices.Backward(slices.Clone(held.Tokens)) {
		if done {
			if gone, err := github.Revoked(ctx, s.Client, token); err == nil && gone {
				held.Drop(token)
			}
			continue
		}
		now, err := github.Check(ctx, s.Client, token, want.Repos, want.Upstreams)
		var unfit *github.UnfitError
		switch {
		case errors.As(err, &unfit):
			why += "A GitHub token of this sandbox is not one for it: " + unfit.Error() + ". Revoke it.\n\n"
			if held.InUse == token {
				held.InUse = ""
			}
		case errors.Is(err, github.ErrRefused):
			why += "GitHub refuses a token of this sandbox: it was revoked, or its time is over.\n\n"
			held.Drop(token)
		case err != nil: // one before it can be of another account, and work
			failed = errors.Join(failed, err)
			why += "A GitHub token of this sandbox is not used: " + err.Error() + "\n\n"
		default:
			now.Tokens = held.Tokens
			*held, done = *now, true
		}
		if err := s.Tokens.KeepGitHub(vm, held); err != nil {
			return false, "", err
		}
	}
	if done {
		return true, why, s.Tokens.KeepGitHub(vm, held)
	}
	return false, why, failed
}

func (s *Setup) sayToken(held *github.Identity, why, path string) {
	text := fmt.Sprintf("%sGitHub: %s, with a token that ends on %s", why, held.Bot, held.Expires.Local().Format("2006-01-02"))
	if time.Until(held.Expires) < soon {
		text += fmt.Sprintf(". To replace it, make another one, save it alone in %s, and run start again", path)
	}
	if others := len(held.Tokens) - 1; others > 0 {
		text += fmt.Sprintf(". %d more of this sandbox still work: revoke them on https://github.com/settings/tokens", others)
	}
	s.Say(text)
}

// Revoke waits until GitHub refuses every token that was handed over for a VM: only their owner can revoke them.
func (s *Setup) Revoke(ctx context.Context, vm string) error {
	held, err := s.Tokens.GitHub(vm)
	if errors.Is(err, vault.ErrNone) {
		s.Say("What this sandbox held is gone. If it had a GitHub token, check that none named " + short(vm) + " is left on https://github.com/settings/tokens")
		return nil
	}
	if err != nil {
		return err
	}
	if held == nil {
		held = &github.Identity{}
	}
	// One that was never tried counts too.
	from := s.handOver(vm)
	if _, err := s.takeToken(vm, from, held); err != nil {
		return err
	}
	if strings.TrimSpace(from.odd) != "" {
		return fmt.Errorf("%s holds something else than a GitHub token alone: revoke the token that may be in it, delete the file, then go on", from.path)
	}
	if err := s.dropRefused(ctx, vm, held); err != nil {
		return err
	}
	for len(held.Tokens) > 0 {
		s.Say(fmt.Sprintf("Revoke the GitHub tokens named %s, signed in to GitHub as the bot: https://github.com/settings/tokens\n%d left. This goes on once GitHub refuses them.", short(vm), len(held.Tokens)))
		if err := s.nextRefused(ctx, vm, held); err != nil {
			return err
		}
	}
	return nil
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

func (s *Setup) dropRefused(ctx context.Context, vm string, held *github.Identity) error {
	for _, token := range slices.Clone(held.Tokens) {
		gone, err := github.Revoked(ctx, s.Client, token)
		if err != nil {
			return err
		}
		if gone {
			held.Drop(token)
			if err := s.Tokens.KeepGitHub(vm, held); err != nil {
				return err
			}
		}
	}
	return nil
}

// hub sets git and gh up in the VM.
func (s *Setup) hub(ctx context.Context, vm string, held *github.Identity) error {
	s.Say("gh " + ghVersion + ": installed if it is not there yet")
	address := strconv.FormatInt(held.ID, 10) + "+" + held.Bot + "@users.noreply.github.com"
	if err := s.run(vm).Script(ctx, nil, gh, ghVersion, ghSumX64, ghSumArm64, held.Bot, address); err != nil {
		return fmt.Errorf("gh is not set up: %w", err)
	}
	return nil
}

// hubRules are what the agents are told of GitHub.
func hubRules(say func(string, ...any), held *github.Identity, branches string) {
	say("\n## GitHub\n")
	say("You are `%s`, with no role on the repos you work on. `git` and `gh` are set up.\n", held.Bot)
	for i, up := range held.Upstreams {
		say("- `%s`: work from its `main`, push to its fork `%s`.", up.Name, held.Forks[i].Name)
	}
	say("- In each clone, add the fork as a remote, `git remote add fork https://github.com/<fork>.git`: work that is on no remote counts as lost when this sandbox is destroyed.")
	say("- Push only branches named `%s<topic>`, with `git push fork HEAD:refs/heads/%s<topic>`. Never continue a branch that this sandbox did not make.", branches, branches)
	say("- Open a pull request with `gh pr create --repo <upstream> --head %s:%s<topic>`.", held.Bot, branches)
	say("- The other writes go through the REST API: `gh api repos/<upstream>/issues/<number>/comments -f body=…`, on your own pull requests only.")
	say("- `gh pr view` needs `--json` and the fields you want, without `reviewRequests`: the token may not read teams.")
	say("- When a push is refused because of a workflow file that you did not change, the fork is behind: stop, and ask me to sync it.")
}
