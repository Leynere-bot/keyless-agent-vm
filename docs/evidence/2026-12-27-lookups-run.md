# A sandbox does not see the names that my machine looks up on its network

- **Claim**: C2 of the [threat model](../../THREAT_MODEL.md), for LLMNR, NetBIOS, mDNS and WPAD
- **Date**: 2026-12-27
- **Commit**: none of this project's code is in play: only the runtime's network is
- **Versions**: Windows 11, Docker Sandboxes (`sbx`) 0.57.0
- **Run by**: me, with a script, in 1 minute

4 rows, 4 passed.

Windows asks its network for the names that DNS does not know. A VM that receives these questions can answer them, and Windows then signs in to it, with a login that can be cracked. The plan was to turn these lookups off, which can break printers and screen casting.

## How to do it again

With a sandbox that refuses everything by default, but for one port of the host:

1. In the VM, as root, read every frame of every interface for 45 seconds (a raw socket, `AF_PACKET`).
2. Meanwhile, on the host: `Resolve-DnsName` for an invented name under `.local`, for two others with `-LlmnrOnly` and `-LlmnrNetbiosOnly`, and for `wpad` with `-LlmnrNetbiosOnly`.
3. Search the frames for these names, written as LLMNR and mDNS write them, then as NetBIOS does.
4. On the host, at the same time, join the groups of mDNS and LLMNR on each network card, and count the same names.
5. From the VM, send a packet with a name of its own to both groups, and look for it on the host.

## Results

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| Q1 | The lookups of the host that the VM receives | 0 | 0 | VM | pass |
| Q1c | Control of Q1: the same names, heard on the host at the same time | heard | mDNS 72 times, LLMNR 12 times | host | pass |
| Q2c | Control of Q1: the VM receives other frames, and sees those it sends | yes | 15 received, 6 of its own | VM | pass |
| Q3 | What the VM sends to the same groups, heard on the host | 0 | 0 | host | pass |

**A VM of WSL 2 does receive them**: the same script counted 108 of these frames there, on the same day. So the script finds them where they arrive, and the danger is real for a VM on another kind of network.

## Not checked

- **NetBIOS on the host's side**: Q1c counts mDNS and LLMNR only, since Windows keeps NetBIOS' port for itself. That the script finds a NetBIOS question was tried with an invented one.
- **Q3 for other packets**: only mDNS' and LLMNR's groups were tried.
- **IPv6**: the VM reads its frames too, but the host's lookups were counted over IPv4 only.
- **Another runtime, or another version of this one**: the plan asks for this run again if the runtime changes.
