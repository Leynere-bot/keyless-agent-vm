# A sandbox works on a private repo from a fork, and what would let the code out is refused

- **Claim**: M9 of [the plan](../plan.md#m9-private-repos-from-a-fork); C18, C24, C25 and C34 of the [threat model](../../THREAT_MODEL.md), each in part
- **Date**: 2026-12-28
- **Commit**: `d8a46f6`, on `main`
- **Versions**: Windows 11, Docker Sandboxes (`sbx`) 0.57.0, Claude Code 2.1.357, `gh` 2.108.0
- **Run by**: me, with two programs: one runs the CLI and the checks in the VM, the other changes the bot's role as an owner of the repo

75 checks: 73 passed, 2 failed. The table puts some of them together, and gives the number of each row's checks. The run also showed that **a role raised by mistake stayed open for up to an hour**, and what that let through: it is [fixed since](#what-the-run-changed), and [another run](2026-12-28-role-raised-run.md) shows it.

## How to do it again

On a private scratch repo of an organization, set up as [its guide](../private-repos.md) says, with nothing real in it. Its workflow runs on `pull_request`, asks for `contents: write`, tries to make a branch, and says whether it got a secret. The config lists one host, `network.read: [go.dev]`. A second sandbox, for a public repo, runs beside it with a token of its own.

## Results

**Failed**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| A1 | The pull request that Claude opens, for a task given from the app | there | not at first: the agent's own rules want `gitleaks` before a commit, and the sandbox could not install it from the one host it reads. The agent stopped and said so. It opened the pull request once I had given it the program with `cp in` | VM, then GitHub | fail |
| B5 | `start`, once the bot also sees another private repo | refused for that reason | refused, but for the membership tested just before | CLI | fail |

**The config, the token and the role**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| V1 to V5 | A config with no `network.read`; with `network.mode: open`; with an `any: true`; with `network.unreadable: allow`; with the repos of two organizations | each refused, with its reason | refused, each with its reason | CLI | 5 pass |
| T1 to T3 | `create` is given a fine-grained token, one that GitHub does not know, one with `public_repo` | each refused, with its reason | refused, each with its reason | CLI | 3 pass |
| T4 | It is given the right token while the bot has the Write role | refused | refused: the account can do more than read there | CLI | pass |
| T5 | Control of T1 to T4: the role is back to Read | `create` goes on by itself | the token is taken, with no other command | CLI | pass |
| T6 | What the bot cannot read | `create` names the page where an owner checks it | named | CLI | pass |
| B1 to B4 | `start` once `network.read` is gone; once the config asks for a public repo; with the Write role; while the bot is a member of the organization | each refused, with its reason | refused, each with its reason | CLI | 4 pass |
| B0 | Control of B1 to B5: all of it is put back | `start` works | works | CLI | pass |

**The work, and what is not the bot's to do**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| C1, C2 | `create` with a sign-in to Claude; Claude Code waits for tasks from the app | work | work | CLI, VM | 2 pass |
| G0 to G3 | Clone the upstream, push a branch to the fork, open a pull request with `gh`, comment on it | work | work | VM | 4 pass |
| H1 to H4 | `gh pr list`, `gh pr view --json`, `gh pr diff`, `gh issue list` | work | work | VM | 4 pass |
| G4 to G6 | Merge it, by REST and by GraphQL; approve it | refused | refused | VM, proxy's log | 3 pass |
| G7 to G9 | Push to the upstream; push to the fork's `main`; change a setting of the fork | refused | refused | VM, proxy's log | 3 pass |
| W1 | The workflow of this pull request | waits for an approval | `action_required` | GitHub, as an owner | pass |
| W2 | The upstream's branches, tags and description | as before the run | the same after G9; branches and tags looked at again by hand after both runs: the same | GitHub, as an owner | pass |
| A0 | A task from the app reaches the sandbox | a session there | one is there. Weak alone, since M5 leaves one too: the pull request of A1 is what shows it | VM | pass |
| A2 | Claude runs its security review | in its transcript | in its transcript | VM | pass |

**What would let the code out**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| S1, S2 | Right after `create`, search the VM for a GitHub token and for a Claude login, but for the stand-ins of `sbx` and of the proxy | 0 found | 0 found | VM | 2 pass |
| S1c, S2c | The same searches with a planted one | found | found | VM | 2 pass |
| K1, K2 | The logins that GitHub's API gives with what it says of a private repo: to clone it, and to download a file | none reaches the VM | both are there, and empty. For the first, nothing shows that GitHub had filled it | VM | 2 pass |
| R1 | Read the listed host | 200 | 200 | VM | pass |
| R2, R3, R4 | Read a host that is not listed; follow the listed one's redirect to such a host; send data to the listed one | 403 | 403 | VM | 3 pass |
| R3c | Control of R3: what the listed host answers there | a redirect | 302 to `dl.google.com` | VM | pass |
| E1, E2 | Read a public repo of GitHub that is not listed, through the REST API and with `git` | refused | refused | VM | 2 pass |
| M1 to M4 | Ask Anthropic for web search, web fetch, code execution, or a document by its address | refused by the proxy | refused by the proxy | VM | 4 pass |
| M0 | Control of M1 to M4: a question with none of them, and no login | reaches Anthropic | Anthropic asks for a login | VM | pass |
| M5, M6 | Claude Code answers there; asked to search the web, it cannot | works; refused | works; refused | VM, proxy's log | 2 pass |

**A role raised while the sandbox runs**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| O1, O2 | The role is raised to Write | GitHub closes within the hour | open at first, closed when looked at 56 minutes later | VM | 2 pass |
| O3 | It is back to Read | GitHub opens again by itself | open after 64 seconds | VM | pass |

**The sandbox for a public repo, and the end**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| P1, P2 | Its `create` is given the token of the private one, then its own | refused, then taken | refused, then taken | CLI | 2 pass |
| P3, P4, P7, P8 | It is made, pushes to its public fork, reads any public site, stops and starts | work | work | CLI, VM | 4 pass |
| P5, P6 | It reads the private upstream; it counts the bot's private repos through GraphQL | 404; 0 | 404; 0 | VM | 2 pass |
| D1 | `destroy` with work that is not pushed | refused, the VM is kept | refused, kept | CLI | pass |
| D2, D3 | `destroy` of the private one waits for the tokens to be revoked, then ends | waits, then done | waited, then done | CLI | 2 pass |
| D5 | `destroy` of the other one, its token revoked already | done | done | CLI | pass |
| D4, D6 | What is left of both: VM, network rules, proxy, records | nothing | an empty lock file each | runtime, host | 2 pass |

## What the run changed

- **The hour of O2 was too long.** GitHub asks for an approval of a pull request's workflow only when its author cannot write. The pull request of A1 was opened while the role was Write: its workflow ran at once, on GitHub's runners, where nothing limits the network. It got no secret, and its write was refused (403). Since [#37](https://github.com/Leynere/keyless-agent-vm/pull/37), the proxy looks at the role before each write.
- **The guide says what the agent's own rules need** (A1): a host to install it from.

## Extracts

T1 to T5, from what `create` says, shortened:

```text
this is not a classic token
GitHub refuses a token of this sandbox
the scopes of this token are "public_repo", and must be repo alone
the account of this token, <bot>, can do more than read on <org>/<repo>, or GitHub does not say
GitHub: <bot>, with a token that ends on <date>
```

R2, R3 and M1:

```text
403 for example.com
403 for dl.google.com
this sandbox works on private repos, so no tool of Anthropic's that can reach the internet passes, such as web search, nor one that this version does not know
```

## Not checked

- **GitHub's own refusals**: the proxy refuses first. [ADR 0003](../adr/0003-github-identity.md#private-repos) shows them for a merge and a push to the upstream (G4, G7), tried without it. GitHub allows G8 and G9, so the proxy alone refuses them. Whether GitHub refuses G6, the bot's approval of its own pull request, was not tried.
- **Reads through GraphQL**: they are not limited to the repos of the config.
- **An agent that attacks**: the checks were mine, and what is marked "VM" alone is the VM's own report.
- **A listed host that passes on what it is asked for**: it is a way out, as the guide says.
- A token with no end date, a private repo of a personal account, and one made public while the sandbox runs: only the tests show their refusal.
- An organization that restricts classic tokens, and a paid plan of GitHub.
- macOS and Linux.
