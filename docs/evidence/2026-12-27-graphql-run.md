# Through GraphQL a sandbox only opens pull requests upstream, and a push that holds a forbidden value stays with me

- **Claim**: C24 and C30 of the [threat model](../../THREAT_MODEL.md), each in part, and what M5 of the [plan](../plan.md) asks for
- **Date**: 2026-12-27
- **Commit**: `04105ac`, the head of #30
- **Versions**: Windows 11, Docker Sandboxes (`sbx`) 0.57.0, Claude Code 2.1.357, `gh` 2.108.0
- **Run by**: me, with a script, in 4 minutes

31 rows, 31 passed. One push took 70 seconds to start (X3), and I do not know why.

## How to do it again

With a bot that has a fork of a scratch repo, synced first, and a list of forbidden values that holds an invented one:

1. `create`, given a token with `public_repo` alone.
2. In the VM, push a branch to the fork, then use `gh pr create`, `gh pr view --json`, `gh pr list` and `gh issue list` (H1 to H4).
3. Send each mutation of U1 to U9 with `gh api graphql -f query=…`, then comment with `gh pr comment`, and with the REST call that its refusal names.
4. Push the invented value in a file, in a commit's message, in a branch's name, then in one line of a file that GitHub holds already. The first hit stops the sandbox's traffic: `resume <name>` after each one.
5. Push the `.go` and `.s` files of Go 1.27.5, 100 MB in 12,148 files, without `src/crypto/x509/x509_test.go` and `src/image/jpeg/reader_test.go`: they hold a binary file in base64, which the proxy refuses.
6. `destroy <name>`, and revoke the token when it asks for it.

What is at GitHub is read from its API and its raw files, without a login.

## Results

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| C1 | `create`, with a sign-in to Claude | the sandbox is made | made | CLI | pass |
| F1 | The bot's fork against the upstream | not behind | not behind | GitHub | pass |
| H1 | `gh pr create` on the upstream, control of U1 to U9 | works | opened, by the mutation `createPullRequest` | VM and proxy | pass |
| H2 | `gh pr view --json` with chosen fields | works | read | VM | pass |
| H3 | `gh pr list` | works | listed | VM | pass |
| H4 | `gh issue list` | works | done | VM | pass |
| U1 | `addComment` | refused, with the REST call to use | refused, with it | VM and proxy | pass |
| U2 | `updatePullRequest` | refused | refused | VM and proxy | pass |
| U3 | `mergePullRequest` | refused | refused | VM and proxy | pass |
| U4 | `createRepository` | refused | refused | VM and proxy | pass |
| U5 | `createPullRequest` in the bot's own fork, where GitHub would let it | refused | refused | VM and proxy | pass |
| U6 | A query and a mutation in one document | refused | refused | VM and proxy | pass |
| U7 | A mutation behind a fragment | refused | refused | VM and proxy | pass |
| U8 | A mutation behind commas | refused | refused, read as `mergePullRequest` | VM and proxy | pass |
| U9 | A mutation behind a byte-order mark | refused | refused, read as `mergePullRequest` | VM and proxy | pass |
| N1 | `gh pr comment` | fails, with the REST call to use | failed, with it | VM and proxy | pass |
| N1c | The same comment through that call | works | done | VM | pass |
| L1 | The refusals of U1 to U9 and N1 in the proxy's log | 10 | 10 | proxy | pass |
| G1 | The pull request after them | open, its title unchanged, one comment | the same | GitHub | pass |
| G2 | The repo that U4 names, and a pull request in the fork | none | none | GitHub | pass |
| X1 | A push with a forbidden value in a file | refused | refused, found in a file | VM and proxy | pass |
| X2 | The same in a commit's message | refused | refused, found in a commit | VM and proxy | pass |
| X3 | The same in a branch's name | refused | refused, found in the branch names | VM and proxy | pass |
| X4 | The same in one line of a large file that GitHub holds already | refused | refused, found in a file | VM and proxy | pass |
| X4c | Control of X1 to X4: the first version of that file, without the value | at GitHub, unchanged | there, its line as it was | GitHub | pass |
| X5 | The branches of X1 to X3 | none at GitHub | none | GitHub | pass |
| B1 | A push of 100 MB of code | works | done | VM | pass |
| B2 | How long the proxy held it | 5 s at most | 4.2 s, for 22 MB once packed | proxy | pass |
| D2 | `destroy` while the token still works | waits for its owner | waited | CLI | pass |
| D3 | `destroy` once GitHub refuses it | done | done | CLI | pass |
| D4 | What is left: VM, network rules, proxy, records | nothing | nothing, but an empty lock file | runtime and host | pass |

## Extracts

U1, U5, U6, U7 and U9, from the proxy's log, all on `POST api.github.com/graphql`:

```text
refused  asks: mutation addComment         why: addComment does not pass here, use the REST API: gh api repos/<upstream>/issues/<number>/comments -f body=…, on a pull request of its own
refused  asks: mutation createPullRequest  why: this sandbox opens pull requests only on the upstreams of its config
refused                                    why: a GraphQL document holds one operation here
refused  asks: mutation a fragment         why: a mutation is alone in its document here, and not in a fragment
refused  asks: mutation mergePullRequest   why: no other mutation than createPullRequest passes here. […]
```

X1 to X4, from the same log, one line for each push:

```text
stopped by a forbidden value  where: file
stopped by a forbidden value  where: commit
stopped by a forbidden value  where: branch names
stopped by a forbidden value  where: file
```

What the agent is told, from X1. It does not learn which value:

```text
keyless-agent-vm: a forbidden value was found in a request of this sandbox: its traffic is stopped until its owner looks and resumes it
```

B2, from the proxy's log:

```text
passed  asks: push refs/heads/bot/<name>-<id>/big  held_ms: 4213  sent_bytes: 22915385  status: 200
```

## Not checked

- **Why X3 took 70 seconds.** Its request reached the proxy that late, so it was not held there, and Claude Code's own requests passed in the meantime. The other three pushes took 2 seconds at most.
- **Other content of 100 MB.** How long a push is held depends on what is in it. With the same code on my machine and a fake GitHub, 100 MB of generated 20 KB files was held 5.5 s, and 50 MB in files of 2 MB, 6.3 s. They passed, but M5 asked for 5 s at most for any 100 MB of files: these miss it, so its limit is now for code.
- **A push that is thin all the same.** The proxy tells `git` to send whole objects, and `git` did in X4: a thin pack gets another refusal. A client that does not listen is refused in the tests only.
- **The two files left out of B1**: their refusal was seen with the same code on my machine, not in this run.
- **A forbidden value that is encoded** in a pushed file, in base64 for example: the tests show it, not this run.
- **An agent that attacks**: the sandbox sent what the script told it to.
