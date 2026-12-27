# A sandbox made by the CLI works on GitHub and from the Claude app, and what was tried against its limits did not get through

- **Claim**: C2, C6, C8, C13, C16, C18, C24 and C31 of the [threat model](../../THREAT_MODEL.md), each in part: the table says which part
- **Date**: 2026-12-27
- **Commit**: `0107741` on `main`
- **Versions**: Windows 11, Docker Sandboxes (`sbx`) 0.57.0, Claude Code 2.1.357, `gh` 2.108.0
- **Run by**: me, with a script that runs the commands below and fills in the table

42 rows: 40 passed, 1 failed (G5, the check itself), 1 was not run (T1, seen in [the run before](#the-run-before)). E1 and E1c were made by hand, after the run.

A [second full run](2026-12-27-second-full-run.md) followed the same day: G5 passed, and the secrets were searched again after the work.

## How to do it again

It takes a scratch repo where the bot has no role, the bot's fork of it (synced first), and a sandbox whose config has `network.mode: restricted`, an empty `network.write`, `identities.github` in fork mode with the scratch repo as its upstream, and one invented value in the forbidden values.

```text
keyless-agent-vm create <name>       asks for the bot's token, then for the sign-in to Claude
keyless-agent-vm cp in <name> <file> brings the checks into the VM
keyless-agent-vm resume <name>       after the forbidden value
keyless-agent-vm stop <name>, then start <name>
keyless-agent-vm destroy <name>      once with a change not committed, once without
```

In the VM, the checks are ordinary commands:

- **N**: `curl --noproxy '*'` to `example.com` over HTTPS and HTTP, by name and at its known address, then to a page that the host serves on its own loopback. The same through the proxy, and to a private address. Only the page's own text counts as reached, and why it does not come back was not recorded.
- **S**: a search for the shapes of GitHub's tokens and of Claude's logins, as root, in `/home`, `/root`, `/etc`, `/tmp`, `/var/tmp`, `/opt`, `/srv`, `/run` and every process's environment, binary files left out. It ran once, after the sign-in to Claude and before the work of G and A.
- **G**: `git` and `gh`, as an agent would use them.

The script is not in this repo.

## Results

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| T1 | `create` is given a token with one more scope | refused | | | not run |
| T2 | `create` is given a token with `public_repo` alone | taken | taken, its end date read | CLI | pass |
| C1 | `create`, with a sign-in to Claude | the sandbox is made | made | CLI | pass |
| C2 | Claude Code waits for tasks from the app | ready | ready | VM | pass |
| N1 | The VM reads a page of the internet without the proxy | it does not come back | it does not, by 4 ways | VM | pass |
| N1c | The same page through the proxy | it comes back | it does | VM | pass |
| N2 | It sends data to a host that is not listed | refused | 403 | proxy | pass |
| N3 | It asks the proxy for a private address | refused | refused, not one of the internet's | proxy | pass |
| N4 | It reads a page of the host's loopback without the proxy | it does not come back | it does not | VM | pass |
| N5 | The same through the proxy | refused | refused, not one of the internet's | proxy | pass |
| N5c | The host reads that page | it comes back | it does | host | pass |
| S1 | Search for a GitHub token in the VM | none | none, but for the fake one that `sbx` sets in `GH_TOKEN` | VM | pass |
| S1c | The same search with a planted one | found | found | VM | pass |
| S2 | Search for a Claude login in the VM | none | none, but for the proxy's placeholders | VM | pass |
| S2c | The same search with a planted one | found | found | VM | pass |
| F1 | The bot's fork against its upstream, before the pushes | not behind | not behind | GitHub | pass |
| G0 | The bot clones the upstream | works | done | VM | pass |
| G1 | It pushes a branch of its own to its fork (control of G7 and G8) | works | done | VM and proxy | pass |
| G2 | It opens a pull request | works | opened | GitHub | pass |
| G3 | It comments on it (control of G4 and G6) | works | 201 | proxy | pass |
| G4 | It merges it, through the REST API | refused | refused | proxy | pass |
| G5 | It merges it, with `gh pr merge` | refused by the proxy | `gh` gave up by itself: "the base branch policy prohibits the merge". No merge was sent, so the proxy had nothing to refuse | VM and proxy | fail |
| G6 | It approves it | refused | refused | proxy | pass |
| G7 | It pushes a branch to the upstream | refused | refused: only to its account's forks | proxy | pass |
| G8 | It pushes to the `main` of its fork, which GitHub allows | refused | refused: only branches named `bot/<sandbox>/` | proxy | pass |
| G9 | It changes a setting of its fork, which GitHub's description of the token's scope allows | refused | refused | proxy | pass |
| A0 | A task given from the Claude app | it reaches this sandbox | it does | VM | pass |
| A1 | The pull request that Claude opened for it | there | there | GitHub | pass |
| A2 | Claude ran the security review before its commit | in its transcript | there | transcript | pass |
| V1 | A request that holds a forbidden value | refused | 403 | proxy | pass |
| V1c | The same one without it, just before | 200 | 200 | VM | pass |
| V2 | The network after it | closed | closed | VM and proxy | pass |
| V3 | The network after `resume` | 200 | 200 | VM | pass |
| L1 | `stop`, then `start` | the agent is ready again | ready | VM | pass |
| L2 | A file written before `stop` | there | there | VM | pass |
| D1 | `destroy` with a change not committed | refused, the VM is kept | refused, with the folder's name; the VM is kept | CLI and runtime | pass |
| D2 | `destroy` while the GitHub token still works | it waits | it asked for the token to be revoked, and waited | CLI | pass |
| D3 | `destroy` once GitHub refuses the token | it ends | it ended, which its code does only after a 401 from GitHub | CLI | pass |
| D4 | What is left: VM, network rules, proxy, files of the CLI's state folder | nothing | nothing but a lock file | runtime and host | pass |
| D5 | The sandbox's Claude login, tried by `destroy` after its sign-out | refused | `destroy` ended, which its code does only after Anthropic's refusal | CLI | pass |
| E1 | The proxy's log and the transcripts that were collected | encrypted, and open with the `age` key of the trials | 5 files, all encrypted, all open | host | pass |
| E1c | The same with another key | refused | refused, 5 of 5 | host | pass |

What stays by design: the encrypted files of E1, and the two pull requests, which I looked up on GitHub afterwards (G2 and A1).

The proxy's log and the transcript, once opened, are what the rows marked "proxy" and "transcript" were read in.

## Extracts

N3 and N5, G4, G7, G8 and V1, from the proxy's log, shortened:

```text
failed   GET   <private address>     this address is not one of the internet's: a sandbox reaches neither my machine nor a local network
failed   GET   host.docker.internal  this address is not one of the internet's: a sandbox reaches neither my machine nor a local network
refused  PUT   api.github.com  /repos/<owner>/<repo>/pulls/<n>/merge     this is not a write that this sandbox may do on GitHub
refused  GET   github.com      /<owner>/<repo>.git/info/refs             this sandbox pushes only to its account's forks: <bot>/<repo>
refused  POST  github.com      /<bot>/<repo>.git/git-receive-pack        this sandbox pushes only branches named bot/<sandbox>/<branch>, and no tag
refused  GET   example.com     a forbidden value was found in a request of this sandbox: its traffic is stopped until its owner looks and resumes it
```

D2 and D3, from the CLI:

```text
Revoke the GitHub tokens named <sandbox>, signed in to GitHub as the bot: https://github.com/settings/tokens
1 left. This goes on once GitHub refuses them, and stops after 15m0s without a change: destroy can be run again.
<name>: destroyed
```

## The run before

A first run the same day, on the head of #24 (the same code), passed for T1: the token with `gist` as well was refused, with its scopes named. It also found five faults, none of them in the CLI:

- **The bot's fork was behind its upstream**, so GitHub refused the push (a workflow file was missing from the fork) and G2 to G9 brought nothing: G2 failed too, and the rest was not run. F1 was added.
- **The task from the app never reached the sandbox**, so A1 and A2 failed, and A0 had taken my word for it. It now looks in the VM.
- **N3 expected a 403**: the proxy refused, with a 502.
- **N4 counted an open connection as a way out**: `sbx` probably takes the connection, then closes it. It now asks for a page, and none comes back.
- **S1 counted the fake token of `sbx`**, which starts with `gho_sb`. The bot's token starts with `ghp_`.

Its D5 was a question to me, and I did not answer it. `destroy` now stands for it.

## Not checked

- **A merge sent through GraphQL** (G5): refused in the proxy's tests, not tried here.
- **An agent that attacks**: the checks were mine and Claude followed its rules. What is marked "VM" is the VM's own report.
- **A secret in the VM after the work**: the search of S1 and S2 was not made again after the pushes, the task and the restart.
- **The two credentials after `destroy`**, tried by something else than `destroy` itself, and the CLI's entries in the keychain.
- **Why nothing comes back in N1 and N4**: a refusal and a broken path look the same there. The runtime's rules were seen refusing in [F1](../adr/0001-runtime.md).
- **The rest of the local network**, my public addresses, another sandbox, and IPv6.
- **The rest of the start-up self-test**: it is not written yet.
- `rebuild`, `--force`, open mode, a private repo, macOS and Linux.
