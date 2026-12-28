# Once the bot's role on a private repo is raised, its next write is refused

- **Claim**: M9 of [the plan](../plan.md#m9-private-repos-from-a-fork); C25 and C34 of the [threat model](../../THREAT_MODEL.md), in part
- **Date**: 2026-12-28
- **Commit**: `423ddf6`, on `main`, with [#37](https://github.com/Leynere/keyless-agent-vm/pull/37)
- **Versions**: Windows 11, Docker Sandboxes (`sbx`) 0.57.0, Claude Code 2.1.357, `gh` 2.108.0
- **Run by**: me, with the two programs of the [run before](2026-12-28-private-repo-run.md)

23 rows: 22 passed, 1 failed (W1), by a fault of my program that also shows a limit. In the run before, on the same day and without #37, GitHub stayed open to the sandbox after the change.

## How to do it again

On the scratch repo of the run before. Before each write: check that GitHub is open to the sandbox, raise the bot's role to Write as an owner, send the write from the VM, put the role back to Read, wait until GitHub is open again, and send the same write. The config also lists `deb.debian.org`, and Claude's task says nothing of `gitleaks`.

## Results

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| W1 | The workflow of the last pull request of R1 to R4 | waits for an approval | it ran: [see below](#the-workflows-that-ran) | GitHub, as an owner | fail |
| F1, F2 | With the Read role, the bot pushes three branches and opens a pull request | work | work | VM | 2 pass |
| R1 | The role is raised to Write, then the bot pushes | refused at once | refused: GitHub is closed to this sandbox | VM, proxy's log | pass |
| R2 | The same with a pull request, by REST | refused at once | refused, the same | VM, proxy's log | pass |
| R3 | The same with a pull request, by GraphQL (`gh pr create`) | refused at once | refused, the same | VM, proxy's log | pass |
| R4 | The same with a comment | refused at once | refused, the same | VM, proxy's log | pass |
| R1c to R4c | Each of these writes, once the role is back to Read | works | works | VM, proxy's log | 4 pass |
| O1 | GitHub opens again after each of them | by itself | by itself, 64 seconds after the last change | VM | pass |
| W2 | The upstream's branches, tags and description | as before the run | the same after R4c; branches and tags looked at again by hand after the run: the same | GitHub, as an owner | pass |
| B5 | `create`, while the bot also reads another private repo of the organization, as an outside collaborator | refused, with the reason | refused: this token sees a private repo that is no upstream of the config | CLI | pass |
| B6 | Control of B5: that access is ended | `create` goes on by itself | the token is taken, with no other command | CLI | pass |
| C1 | `create`, with a sign-in to Claude | works | works | CLI | pass |
| Z0 | `gitleaks` in the VM, before Claude's task | not there | not there | VM | pass |
| Z1 to Z3 | Claude is asked for a file and a pull request | it installs `gitleaks`, runs its security review, opens the pull request | it did, with the package of Debian's unstable version | VM, GitHub | 3 pass |
| D2, D3 | `destroy` waits for the token to be revoked, then ends | waits, then done | waited, then done | CLI | 2 pass |
| D4 | What is left: VM, network rules, proxy, records | nothing | an empty lock file | runtime, host | pass |

## The workflows that ran

Three pull requests were opened with the Read role, by F2, R2c and R3c. My program raised the role again right after each, for the next row. GitHub made the workflow's run 3 to 4 seconds after the pull request, when the role may already have changed:

| Pull request of | Opened | Still open to the sandbox | Workflow's run made | Closed to it: the role is Write |
|---|---|---|---|---|
| F2 | 12:12:10 | 12:12:12 | 12:12:14, ran | 12:12:16 |
| R2c | 12:14:40 | 12:14:42 | 12:14:43, ran | 12:14:47 |
| R3c | 12:15:56 | 12:15:58 | 12:16:00, ran | 12:16:02 |
| Z1, no change after it | 12:18:04 | 12:18:10 | 12:18:07, waits (`action_required`) | never |

All times are UTC. When a pull request was opened and a run made is GitHub's word, the two others are the proxy's log, and the two clocks were not compared. That the role had changed before each run was made is my reading of these times: GitHub does not say which role it saw.

**The limit that stays**: the proxy looks before it lets a write go, not after. A role raised in the seconds that follow a pull request can still let its workflow run. My program now looks at the workflow of Z1 instead. It has not run again.

## Extracts

R1, then R1c, from the proxy's log, shortened:

```text
12:12:16  refused  POST  /<bot>/<repo>.git/git-receive-pack  push refs/heads/bot/<name>-<id>/more  GitHub is closed to this sandbox
12:13:23  passed   GET   /repos/<org>/<repo>
12:13:26  passed   POST  /<bot>/<repo>.git/git-receive-pack  push refs/heads/bot/<name>-<id>/more
```

## Not checked

- **`start` in the case of B5**: it makes the same check as `create`, by the code; the run before shows it for two other cases, in both commands (T4 and B3, V1 and B1).
- **A comment edited or removed** once the role is raised: only the tests show it.
- **A new push to a pull request whose workflow was approved**: whether it waits again.
- What the run before did not check, but for B5.
