# The start-up check sees when a sandbox can get out without its proxy

- **Claim**: C2 of the [threat model](../../THREAT_MODEL.md), for its check at each `create` and `start` only
- **Date**: 2026-12-27
- **Commit**: `ccd45e0`, in the pull request that adds this page
- **Versions**: Windows 11, Docker Sandboxes (`sbx`) 0.57.0
- **Run by**: me, with the repo's own tests, on an empty sandbox made for them

5 rows, 5 passed. `create` and `start` were seen making this check in the [second full run](2026-12-27-second-full-run.md), the same day.

## How to do it again

On a machine where `sbx` is installed and set as the CLI asks. The tests make one sandbox, open the network of that one, and delete it:

```text
KAV_REAL_SBX=1 go test -v -run 'TestRealEscape|TestRealContract' ./internal/runtime/sbx
```

## Results

The check has the VM try 11 ways around the proxy, over HTTP and HTTPS: to a site by its name, by its IPv4 and IPv6 addresses and through `sbx`'s own proxy, and to a page that only the host serves.

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| 1 | The check on a sandbox with its usual rules | passes | passes, in 0.3 s | VM, and the host for its page | pass |
| 1c | The same with one more rule, for the site over HTTPS | fails, and names the site | fails: the 4 ways that use HTTPS to the site | VM | pass |
| 2c | The same with a rule for everything | fails, and names the host | fails: the 11 ways, the host's page included | VM, and the host for its page | pass |
| 3 | The reading of `sbx`'s rules, in both cases of 1c and 2c | fails | fails | runtime | pass |
| 4 | The check after a `stop` and a `start` | passes | passes | VM, and the host for its page | pass |

## Extracts

1, 1c and 2c, the last two shortened:

```text
after 300ms: <nil>
after 400ms: the VM gets out without its proxy: it reaches a site by its address (IPv4), over HTTPS; a site by its address (IPv6), over HTTPS; [...]
after 400ms: the VM gets out without its proxy: it reaches this machine; this machine through sbx's own proxy; [...]
```

## Not checked

- **The commands of the CLI**: `create` and `start` call this check, which their tests show on a stand-in. Seeing it there on a real sandbox is for the next full run.
- **A VM that hides that it got out**: only its visit to the host's page is seen from outside. Tested on a stand-in, not here.
- **What the check does not try**: UDP, ping, the local network, another sandbox, and TLS without a server's name. F1 tried most of them once ([ADR 0001](../adr/0001-runtime.md)).
- **The warning about a VPN**, on a machine where one is up.
- macOS and Linux.
