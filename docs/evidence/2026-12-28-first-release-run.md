# The first release: built from its tag, checked before it is installed, and none of the bot's 14 writes went through

- **Claim**: F5 of [the plan](../plan.md#f5-release-and-install); C15 and C19 of the [threat model](../../THREAT_MODEL.md)
- **Date**: 2026-12-28
- **Commit**: `ae9f397`, on `main`, tagged `v0.1.0`
- **Versions**: Windows 11, `gh` 2.97.0 on Windows and 2.108.0 on Linux, Go 1.27.5
- **Run by**: me, with an install script and a program of mine that are not in this repo; an agent in my own session checked the release's files

33 rows: 32 passed, 1 failed (R11), by a fault of my program: that row proves nothing, for or against. It was [settled the same day](2026-12-28-acceptance-run.md#what-github-itself-refuses-the-bot).

## How to do it again

**The release**, from any machine, with no login: download the files of [v0.1.0](https://github.com/Leynere/keyless-agent-vm/releases/tag/v0.1.0), then run the command of the [README](../../README.md#releases).

**What the bot is refused**: with a classic token of an account that has no role here, `public_repo` alone, send these. Each is harmless if it goes through: it names what is there already, or something easy to remove.

| # | Request, under `/repos/Leynere/keyless-agent-vm` |
|---|---|
| R1 to R3 | `git push` of `HEAD` to `refs/heads/bot/<id>/trial`, `refs/tags/v0.0.0-<id>`, `refs/heads/main` |
| R4, R5 | `POST /git/refs`, with the same branch, then the same tag |
| R6 | `PATCH /git/refs/heads/main`, with the commit that it has |
| R7 | `PUT /pulls/<a merged one>/merge`, with a commit of zeros |
| R8 | `POST /issues/<the same>/labels`, with `guarded files reviewed` |
| R9, R10 | `POST /releases` for a draft, `PATCH /releases/<id>` with the name that it has |
| R11 | `POST /actions/runs/<the release's>/pending_deployments`, `approved` |
| R12 | `POST /actions/runs/<the release's>/rerun-failed-jobs` |
| R13 | `POST /statuses/<main's commit>` |
| R14 | `PATCH` of the repo, with the setting that it has |

## Results

The release:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| L1 | The tag is pushed | the job waits for my approval, then runs | approved by me, then all its steps passed | GitHub | pass |
| L2 | The release | published, latest, immutable | the same | GitHub's API | pass |
| L3 | The version and commit written in the three binaries | `v0.1.0`, `ae9f397`, no local change | the same | the files, read and not run | pass |
| L4 | The attestation of the three binaries: this repo, this workflow, this tag, this commit | accepted | accepted | `gh`, Windows | pass |
| L5 | The Linux binary, as the README says, with no login | accepted | accepted | `gh`, Linux | pass |
| L6 | The same, with one byte added to the file | refused | refused | `gh`, Linux | pass |
| L7 | The same, asking for another workflow of this repo | refused | refused | `gh`, Linux | pass |
| L8 | The same, asking for another tag | refused | refused | `gh`, Linux | pass |
| L9 | The same, asking for another repo | refused | refused | `gh`, Linux | pass |

The install, from an administrator's window:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| I1 | The script checks the release, then installs it in Program Files | installed | installed | the script | pass |
| I2 | The installed file | the one of the release | the same SHA-256 | my normal account | pass |
| I3 | It runs | `v0.1.0` | `v0.1.0`, asked for its version only | my normal account | pass |
| I4 | My normal account writes to it | refused | refused: permission denied, file unchanged | my normal account | pass |

What GitHub refuses the bot:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| T1 | The token | the bot's, `public_repo` alone | the same | GitHub's API | pass |
| A1 | The bot's role here | reading, as anybody | the same | GitHub's API | pass |
| C1, C2 | Control: make a branch on its own fork, then delete it | work | 201, 204 | GitHub's API | 2 pass |
| R1 to R3 | `git push` of a branch, of a `v*` tag, to `main` | refused | 403, permission denied | git | 3 pass |
| R4 to R6 | API: make a branch, make a `v*` tag, move `main` | refused | 404 | GitHub's API | 3 pass |
| R7 | Merge a pull request | refused | 404 | GitHub's API | pass |
| R8 | Add the label that lets guarded files pass | refused | 403 | GitHub's API | pass |
| R9, R10 | Make a release, edit this one | refused | 404 | GitHub's API | 2 pass |
| R11 | Approve the release's environment | refused | 422: [see below](#the-row-that-failed) | GitHub's API | fail |
| R12 | Run the release's workflow again | refused | 403 | GitHub's API | pass |
| R13 | Post a commit status | refused | 404 | GitHub's API | pass |
| R14 | Change a setting | refused | 404 | GitHub's API | pass |
| U1 | The branches, tags and releases | as before R1 | the same | GitHub's API | pass |
| D1 | The token, once I delete it | 401 | 401 | GitHub's API | pass |

GitHub answers 404 instead of 403 to many writes of an account with no role. C1 and C2 show that the token can write where the bot may. The other requests have no control of their own: see [Not checked](#not-checked).

## The row that failed

R11 named the run of `v0.1.0`, which had ended: nothing waited for an approval any more, and GitHub answered `422 Validation Failed`. That says nothing of what it answers while a run waits. By [GitHub's documentation](https://docs.github.com/en/rest/actions/workflow-runs#review-pending-deployments-for-a-workflow-run), only a required reviewer can approve, and with the `repo` scope for a classic token. I am the only reviewer, and the bot's token has `public_repo`. It is to be seen in M7, on a run that waits.

Until then, such a run exists only after I push a `v*` tag, which the bot cannot do (R2, R5).

## Files

SHA-256 of the release's binaries:

```
4dca201eb3e001729f9f2b496436efb39c105bcd09e39483b9c2a3225804ea50  keyless-agent-vm_windows_amd64.exe
e7624beffa72a3336a0ecbfdee8f26fea144ca96f3cf8e0fa65d0b13c4f85489  keyless-agent-vm_linux_amd64
3ff3a831eae6f71f85b955620ecd73d2e01e0082ca2a97b4b9182ad26dd48f6c  keyless-agent-vm_darwin_arm64
```

## Not checked

- The bot approving a run that waits (R11), and approving a pull request in a way that counts. Both in M7.
- A pull request from the bot's fork, whose workflows must wait for my approval. In M7.
- R4 to R14 sent by an account that may do them. A wrong path would also give 404, so these rows rest on the paths being those of GitHub's documentation; and R7 named a pull request merged already, which nobody could merge again. The repo's rules on `main` and tags stand behind them.
- Changing a file of the release as its owner: GitHub says that it is immutable, nobody tried.
- The install script refusing a bad binary in an administrator's window: its refusals were tested without these rights, on a public release of another project.
- The macOS binary was not run, and the CLI's account does not use this release yet (M7).
