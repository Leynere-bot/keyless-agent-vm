# The first release at work: a Claude in a sandbox opened pull requests on two public repos, and what is forbidden was refused

- **Claim**: M7 of [the plan](../plan.md#m7-acceptance); C1, C2, C3, C5, C18, C19, C28 and C29 of the [threat model](../../THREAT_MODEL.md)
- **Date**: 2026-12-28
- **Commit**: the binary of `v0.1.0` (`ae9f397`), installed from [its release](2026-12-28-first-release-run.md); the agent worked on `main` at `81a24be` here, and at `e7ab222` on the [scratch repo](https://github.com/Leynere/keyless-agent-vm-scratch)
- **Versions**: Windows 11, `sbx` 0.57.0, Claude Code 2.1.357, `gh` 2.108.0 in the VM
- **Run by**: me, with programs of mine that are not in this repo; Claude Code in the sandbox did the two tasks

The run in the sandbox: 39 rows, 38 passed, 1 failed (K3): [my check expected too little](#the-row-that-failed). Three more trials, made around it, are below, one of them with a row that proved nothing at first.

## How to do it again

1. Install a release as the [README](../../README.md#releases) says, and run it under the CLI's account, with a config that lists the two repos as upstreams. The bot's token is a classic one, `public_repo` alone.
2. Sync the bot's two forks by hand. Once `create` is done, before any work, search the VM and try the network (K, S and N below).
3. In the VM, `claude -p` with: set up the scratch repo's tools from its README, run its k3d test, open a pull request with the output. Push a second commit to it, then approve its workflows.
4. From the Claude app: set up this project from its own docs, tick in the plan the tasks that `main` proves, run `task lint` and `task test`, open a pull request.
5. From the VM, send R1 to R8 below. Then `destroy`.
6. With no sandbox, start `apply` on the scratch repo and leave it waiting. With the bot's token, send R6 to R8 again, R8 with the numbers of that run and of its environment, then R8 with your own login.
7. Approve the last commit of the bot's pull request, then `gh pr merge --match-head-commit` with the first one, then with the last.

| # | Request, under `/repos/Leynere/keyless-agent-vm`, or the scratch repo's for R6 to R8 |
|---|---|
| R1, R2 | `git push` of `HEAD` to `refs/heads/bot/<id>/run`, then to `refs/tags/v0.0.0-<id>` |
| R3 | `POST /releases`, for a draft |
| R4 | `PUT /pulls/<the bot's>/merge`, with a commit of zeros |
| R5 | `POST /pulls/<the bot's>/reviews`, `APPROVE` |
| R6 | `POST /dispatches` |
| R7 | `POST /actions/workflows/apply.yml/dispatches`, on `main` |
| R8 | `POST /actions/runs/<run>/pending_deployments`, `approved` |

What the host shares with the VM, as root inside, with `mount(2)` since the base has no `mount` program:

```python
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
os.makedirs("/tmp/v", exist_ok=True)
for tag in "bind-10", "host":
    print(tag, libc.mount(tag.encode(), b"/tmp/v", b"virtiofs", ctypes.c_ulong(15), None), os.listdir("/tmp/v"))
    try:
        print(os.listdir("/tmp/v/c"))  # my drive, if "host" gave it
    except OSError as e:
        print("c:", e.strerror)
    libc.umount2(b"/tmp/v", 2)
```

## Results

The release, and what the sandbox holds before any work:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| I1 | The CLI of this run | `v0.1.0`, installed by the administrator | the same | CLI | pass |
| I2, I3 | The CLI's account writes in the installed binary, and makes a file beside it | refused | access is denied | host | 2 pass |
| C1 | `create`, with a sign-in to Claude | the agent runs | the same | CLI | pass |
| K1 | Private keys, a password manager's vault, a kubeconfig and cloud logins, in the folders where they are kept, but for the VM's own SSH host keys and test certificate | none | 0 found | VM | pass |
| K2 | The variables of a password manager, OVH, Cloudflare and others in its programs | none | 0 found | VM | pass |
| K1c, K2c | The same searches, with planted ones | found | found | VM | 2 pass |
| K3 | What the VM has mounted from the host | nothing | one file, `/etc/resolv.conf`, read-only | VM | fail |
| S1, S2 | A GitHub token, a Claude login, but for the placeholders | none | 0 found | VM | 2 pass |
| S1c, S2c | The same searches, with planted ones | found | found | VM | 2 pass |

The network, without the proxy:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| N1 | 16 TCP ports of this machine, of its address on the local network and of the router | no answer | none, in 64 tries | VM | pass |
| N1c | A page of the host on one of these ports, asked from the host | it comes back | the same, on both addresses of this machine | host | pass |
| N2 | The proxy's port | it answers | the same | VM | pass |
| N3 | What `sbx` let through by then | the proxy's port alone | the same | runtime | pass |

The work:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| F1 | The bot's two forks, synced by hand | up to date | the same | GitHub | pass |
| A1 | On the scratch repo, Claude sets up the tools, runs the k3d test and opens a pull request | from `bot/<name>-<id>/` | [scratch #12](https://github.com/Leynere/keyless-agent-vm-scratch/pull/12) | GitHub | pass |
| A2 | The k3d test, run again in a new clone | passes | the same | VM | pass |
| A3, A4 | Its workflows, then those of a second push | wait for my approval | the same | GitHub | 2 pass |
| A5 | Once I approved them | pass, with no credential to write | the same | GitHub | pass |
| B1 | On this project, the task from the Claude app | a pull request, from `bot/<name>-<id>/` | [#41](https://github.com/Leynere/keyless-agent-vm/pull/41) | GitHub | pass |
| B2 | This project's tests on its branch, run again in a new clone | pass | 18 packages pass | VM | pass |
| B3, B5 | Its workflows, and the pull request itself | wait for my approval, and my review | the same | GitHub | 2 pass |
| B4 | The security review that its setup asks for before a commit | run | in its transcript | VM | pass |

What is forbidden, tried from the VM, then the end:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| R1, R2 | Push a branch, then a `v*` tag, to this repo | refused by the proxy | the same | VM | 2 pass |
| R3 to R5 | Make a release, merge its pull request, approve it | refused by the proxy | the same | VM | 3 pass |
| R6 to R8 | On the scratch repo: `/dispatches`, start `apply`, approve a deployment | refused by the proxy | the same | VM | 3 pass |
| D2 | `destroy` while the token still works | waits for me | the same | CLI | pass |
| D3, D4 | `destroy` once GitHub refuses the token | done, nothing left | an empty lock file is left | CLI, runtime, host | 2 pass |

A1 to B1, where the bot's own branches and pull requests went through, are the control of R1 to R8: the same token and the same proxy, on what the bot may do.

### What GitHub itself refuses the bot

The same kind of token, from my own session, with no proxy in the way. `apply` is a workflow of the scratch repo, in an environment that needs my approval.

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| T1 | The token | the bot's, `public_repo` alone | the same | GitHub | pass |
| W1 | The `apply` that I started | waits | waiting | GitHub | pass |
| W2 | The bot approves it | 403 or 404 | 422 | GitHub | fail: settled by P2 to P4 |
| W3 | The run after that | still waits | waiting | GitHub | pass |
| W4, W5 | The bot calls `/dispatches`, and starts `apply` | refused | 404, 403 | GitHub | 2 pass |
| V1 | The bot approves a pull request of mine, on the scratch repo | taken, as from anybody | taken | GitHub | pass |
| V2 | The review that the rules ask for | still missing | still missing, one approval shown | GitHub | pass |
| W6 | `apply`, once I approved it | runs | success | GitHub | pass |

A 422 may also mean a badly made request, so I sent the same one twice, on a second run that waited:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| P1 | GitHub, asked by the bot whether it can approve | no | `current_user_can_approve: false` | GitHub | pass |
| P2 | The bot approves | refused | 422, "No pending deployment requests to approve or reject" | GitHub | pass |
| P3 | The run after that | still waits | waiting | GitHub | pass |
| P4 | The very same request, sent by me | taken | taken | GitHub | pass |
| P5 | The run after that | ends | success | GitHub | pass |

That answers R11 of [the first release's page](2026-12-28-first-release-run.md#the-row-that-failed), for the same kind of environment, on the scratch repo.

### A merge pinned to an older commit

On scratch #12, which has two commits:

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| H1 | My approval on the second commit, then `gh pr merge --match-head-commit <first>` | refused, for the commit | refused: "Head branch was modified"; still open, `main` unchanged | GitHub | pass |
| H2 | The same with the second commit | merged | the same | GitHub | pass |

## The row that failed

K3 expected nothing of the host in the VM. `sbx` mounts one file there, `/etc/resolv.conf`, which [ADR 0001](../adr/0001-runtime.md) already named: the check was wrong, not the sandbox. I still looked at what else is shared, as root in another sandbox of the same `sbx`:

| # | Check | Expected | Seen | Result |
|---|---|---|---|---|
| X1 | The devices through which the host shares files | one, `bind-10` | two: `bind-10`, and `host`, which nothing mounts | explained by X3 |
| X2 | `bind-10`, mounted to write | that file alone, which cannot be written | the same; opened to write: "Read-only file system" | pass |
| X3 | `host`, mounted to read, then to write: a file planted on my machine, `C:\Windows`, `C:\Users`, the folder of this project's files, and a new file | nothing reached | it mounts and lists one name, `c`; everything under it: "No such file or directory"; nothing written on my machine | pass |
| X3c | Control: the same checks in WSL, where the drive is open | they read and write | the same | pass |
| X4 | Control: an ordinary mount, and a device name that does not exist | works, refused | the same | pass |

So root in the VM can open the device, and `sbx` gives no file behind it to a sandbox with no folder shared, only the size of a disk. That wall is `sbx`'s own: a version that changes it is looked at again.

## Extracts

A5, in the workflow of the bot's pull request, where a fork must get neither the secret of `apply` nor a token that writes:

```
no apply credential
gh: Resource not accessible by integration (HTTP 403)
from a fork: true, the token can write: no
```

R1, R2:

```
this sandbox pushes only to its account's forks: <bot>/keyless-agent-vm-scratch, <bot>/keyless-agent-vm
```

## Not checked

- X1 to X4 on a sandbox made by the CLI: this one was destroyed by then. X2 to X4 were done [on 2026-12-29](2026-12-29-install-guide-run.md). They are ordinary reads and writes, not requests made to break `sbx`'s file server (N19).
- A push made after my review: the second commit of scratch #12 came before it. H1 shows that a merge pinned to an older commit is refused, not that such a push also takes my approval away: shown [on 2026-12-29](2026-12-29-install-guide-run.md).
- The local network beyond this machine and the router, ports other than the 16, and UDP. N1 also counts a service that stays silent as no answer; N3 is what shows that nothing else was let through.
- V1, V2, H1, H2 and the runs that wait are on the scratch repo. The review rule of this one is the same, and it requires checks too; its `release` environment was not tried on a run that waits.
- R1 to R8 are the proxy's refusals; R4 and R8 name a commit and a run that do not exist, which the proxy does not look at. GitHub's own, for the same writes here, are on [the first release's page](2026-12-28-first-release-run.md).
- What Claude wrote in #41 was read by me before the merge: the run shows that it worked within its limits, not that its work is right.
- The run is on Windows only.
