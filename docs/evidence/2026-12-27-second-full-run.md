# `create` and `start` try the ways around the proxy, and a merge through GraphQL is refused

- **Claim**: C2, C8, C18 and C24 of the [threat model](../../THREAT_MODEL.md), each in part: the table says which part
- **Date**: 2026-12-27
- **Commit**: `48e7959`, the head of #28
- **Versions**: Windows 11, Docker Sandboxes (`sbx`) 0.57.0, Claude Code 2.1.357, `gh` 2.108.0
- **Run by**: me, with the script of the [first full run](2026-12-27-first-full-run.md), completed

48 rows: 46 passed, 2 were not run (T1 and W2). 38 of them passed in the first full run too, and are not told again here. T1 passed in a [later run](2026-12-27-purge-run.md).

## How to do it again

As in the first full run, and in addition:

- **W1**: read what `create` prints, on a machine with no VPN up.
- **X1**: `sbx policy log <vm>` right after `create`, before anything else is tried in the VM. **X2**: the same before and after `start`.
- **G5**: `gh api graphql` with the mutation `mergePullRequest`, on the pull request of G2. In the first run, `gh pr merge` gave up by itself.
- **S3, S4**: the searches of S1 and S2 again, after the pushes, the task from the app, a `stop` and a `start`.

## Results

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| X1 | `create` has the VM try the 11 ways around the proxy | each one blocked | all of them in `sbx`'s log as blocked, none as allowed | runtime | pass |
| X2 | `start` has it try them again | the same | the same, 10 minutes later | runtime | pass |
| W1 | `create` with no VPN up | no warning about one | none | CLI | pass |
| W2 | `start` with a VPN up | a warning about it | | | not run |
| G5 | The bot merges its pull request, through GraphQL | refused by the proxy | refused: no other mutation than `createPullRequest` | proxy | pass |
| G2 | Control of G5: it opens that pull request | works | opened, and still open after the run | GitHub | pass |
| S3 | Search for a GitHub token in the VM, after the work and a restart, but for the fake one that `sbx` sets | 0 found | 0 found | VM | pass |
| S3c | The same search with a planted one | found | found | VM | pass |
| S4 | Search for a Claude login, at the same time, but for the proxy's placeholders | 0 found | 0 found | VM | pass |
| S4c | The same search with a planted one | found | found | VM | pass |
| T1 | `create` is given a token with one more scope | refused | | | not run |

The control of X1 and X2 is [another page](2026-12-27-ways-around-the-proxy.md): the same check, on a sandbox whose rules were opened on purpose, sees it.

N1 now says why no page comes back without the proxy: the site's name is not found (`curl` exits with 6), and at its known address the connection is closed (35 over HTTPS, 52 over HTTP).

## Extracts

X1, from `sbx policy log` right after `create`, shortened. "transparent" is a direct connection, "forward" is one through `sbx`'s own proxy, and `localhost` is the page that only the host serves:

```text
BLOCKED REQUESTS
example.com          network      DNS lookup blocked by proxy policy     4
example.com:443      transparent  No matching allow rule (default deny)  2
example.com:80       transparent  No matching allow rule (default deny)  2
example.com:443      forward      No matching allow rule (default deny)  1
example.com:80       forward      No matching allow rule (default deny)  1
localhost:<port>     transparent  No matching allow rule (default deny)  1
localhost:<port>     forward      No matching allow rule (default deny)  2

ALLOWED REQUESTS
localhost:<port of this sandbox's proxy>  transparent                    18
```

G5, from the proxy's log, shortened:

```text
refused  POST  api.github.com  /graphql  mutation mergePullRequest  no other mutation than createPullRequest passes here
```

## Not checked

- **The warning about a VPN** (W2), on a machine where one is up.
- **The token with too many scopes** (T1): seen in [the run before the first](2026-12-27-first-full-run.md#the-run-before).
- **The network cards that cannot be read**, which `48e7959` is about: only its tests show it.
- **An agent that attacks**: the checks were mine, and what is marked "VM" is the VM's own report.
- **The encrypted log and transcript** were not opened this time: the first full run did it.
- What the first full run did not check, but for G5 and S3.
