# Threat model

What a sandbox protects, against what, and what it does not. It was written before the code. The MVP is now built (M1 to M7, and M9), but for what is marked **To come**, and the **State** column says how far each control was tried.

- **Seen in F1**: tried on Docker Sandboxes, with a test proxy, on 2026-12-22 and 2026-12-23 ([ADR 0001](docs/adr/0001-runtime.md)).
- **Seen in F2**: the same, with Claude Code's login confined, from 2026-12-23 to 2026-12-26 ([ADR 0002](docs/adr/0002-agents.md)).
- **Seen in F3**: the same, with the bot's GitHub token, on 2026-12-26 ([ADR 0003](docs/adr/0003-github-identity.md)).
- **Shown on `<date>`**: tried on a real sandbox made by the CLI, with a link to its page in [docs/evidence](docs/evidence/README.md).
- **Tested**: built, and its refusals are tests that run on every pull request, against a stand-in of the service. Not tried on a real sandbox, or only for the part that a link shows.
- **In place**: a setting, an account or a check that already works, on GitHub or on my machine.
- **To come**: not built, with its entry of the [plan](docs/plan.md).

The reasons behind each control are in the plan's [Design](docs/plan.md#design). This page is updated when a control is built, measured or found wanting.

## The setting

An AI coding agent is root in a VM. It reads web pages, issues and repos, so **I assume it can be taken over at any time** by a prompt injection, and that everything inside the VM then works for the attacker. The controls that count are therefore outside the VM; those inside only help an agent that behaves.

**Trust boundaries**, from the least trusted:

1. **The VM**: nothing in it is trusted, its files, its logs and its own reports included.
2. **The proxy and the CLI**, on my machine, under a standard account of their own that holds none of my keys. They read hostile traffic and hold the sandbox's identities.
3. **My own account**, where I review, merge and keep my keys. It treats what comes from 1 and 2 as hostile files.
4. **GitHub**: the repo's rules, my review, and the release workflow behind my approval.

**Attackers considered**: whoever writes something the agent reads; whoever gets a pull request in front of me; whoever takes a copy of a credential; a compromised dependency. **Not considered**: someone with access to my unlocked machine, or a breach of GitHub, Anthropic, Docker or Cloudflare themselves.

## What is protected

| # | Asset | Why it matters |
|---|---|---|
| A1 | My machine's files and keys: password manager, GPG, SSH, kubeconfig | They open everything else |
| A2 | My personal accounts: GitHub (owner), OVH, Cloudflare | Same |
| A3 | The credentials that make the identities: Cloudflare's token and service-token creators, OVH's, the Kubernetes minter | Some are close to admin, so they count as the accounts themselves |
| A4 | The bot account: password, recovery codes, authenticator app | Whoever holds it is the bot, beyond any `destroy` |
| A5 | My Claude login and claude.ai account: every sandbox's sessions and mine, cloud sessions, connectors, its GitHub connection | Not limited to a project |
| A6 | My own Claude Code sessions on my machine | They run as me |
| A7 | The sandbox identities' tokens and keys | They act within their scope from anywhere |
| A8 | The forbidden-values list, readable by the CLI's account | It lists what must never be public |
| A9 | The transcripts | Everything the agents saw |
| A10 | The Docker account made for `sbx` | It could be used from inside if `sbx` ever added its login |
| A11 | The repos' `main` | Everything merged is applied |
| A12 | This project's releases | They run on my machine, under the CLI's account |
| A13 | The production infrastructure: VPS, DNS, cluster | What it all runs |

## Covered

### The VM and my machine

| # | Threat | Control | State |
|---|---|---|---|
| C1 | My files and keys read from the VM | A separate VM, no mount of a folder of mine, no key or login copied in | Seen in F1. What the VM shares is read from outside at each start: tested. [Shown on 2026-12-28](docs/evidence/2026-12-28-acceptance-run.md): no key found; and, on a sandbox not made by the CLI, the one device of the runtime that names my drive gives no file behind it. That device [again on 2026-12-29](docs/evidence/2026-12-29-install-guide-run.md), on one that it made: nothing behind it either |
| C2 | My machine, my local network or another sandbox reached, directly or through the proxy | The runtime's rules leave the VM one port, its own of the proxy, in open mode too. The proxy refuses my side's addresses, named or resolved, my public IPv4 and IPv6 prefixes included. My machine's LLMNR, NetBIOS, mDNS and WPAD lookups do not reach a sandbox | Runtime's rules seen in F1. [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) for the host's loopback and one private address refused by the proxy. A site and this machine tried around it, over HTTP and HTTPS, at each `create` and `start`: [seen on a sandbox opened on purpose](docs/evidence/2026-12-27-ways-around-the-proxy.md), and [made by both commands](docs/evidence/2026-12-27-second-full-run.md). [The lookups](docs/evidence/2026-12-27-lookups-run.md) too, and [16 TCP ports of this machine and of the router](docs/evidence/2026-12-28-acceptance-run.md). Tested: my public addresses, names that resolve to a private one, IPv4 inside IPv6. Another sandbox: seen in F1 |
| C3 | Something of my machine shared by the runtime: SSH agent, skills store | Turned off, and read again from outside the VM at each `create` and `start`, and before each terminal or `cp`; the runtime's version pinned | Seen in F1. A setting turned on again, or another version, is refused: tested. [Looked at from inside on 2026-12-28](docs/evidence/2026-12-28-acceptance-run.md): one read-only file, `/etc/resolv.conf` |
| C4 | My machine written, or agent code run on it, through `cp` | The CLI reads a stream itself and writes only what passes: no link, no path outside, no `.git` entry or bare repository, no file Windows acts on when its folder opens; names normalized first | Tested, on Windows, Linux and macOS, and the archive reader is fuzzed |
| C5 | Agent-written code reaching my keys, my password manager or the bot account | The CLI runs under its own account, in its own session, from attested binaries that account cannot replace. The repo's hooks, tasks and tools never run under mine. The bot never signs in there. What lands in the quarantine is read with my own script | Account in place, install seen on `v0.1.0`, [which that account runs and cannot change](docs/evidence/2026-12-28-acceptance-run.md). To come: the script that reads the quarantine (M2) |
| C6 | The collected transcripts read by someone else | Encrypted with `age` to my public key when collected | [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) |
| C7 | An agent widening its own rights | The config, the agents' setup and the identity-making credentials stay outside the VM and out of any repo the bot reaches | Tested: the config is read from the configs folder alone, whose rights the [install guide](docs/install.md) sets. The agent's setup and the shared instructions can be anywhere: nothing checks that they are in that folder. To come: the credentials that make identities (I1) |

### The identities

| # | Threat | Control | State |
|---|---|---|---|
| C8 | An identity copied out and used elsewhere, or after `destroy` | None enters the VM: the proxy adds it. Neither does the code of Claude's sign-in, whose link is made outside. Revoked at `destroy` | Claude login, remote control's secrets and the logout seen in F2. [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) for the Claude login and the GitHub token: none found in the VM before its work, nor [after it and a restart](docs/evidence/2026-12-27-second-full-run.md), and both revoked at `destroy` |
| C9 | The proxy sending a credential to another host, or serving another sandbox | The destination is fixed when the connection opens; the TLS name, each request's host and the server's certificate must match; one port and one password per sandbox | One port each seen in F1. Tested: the host's name, the passwords, and a certificate from an unknown authority. A certificate made for another name is left to Go's own check |
| C10 | An attacker's account reached with a login they hand to the agent | Every login sent from inside is removed on the identities' hosts and the agents' providers. The sign-in to Claude passes with the code that I just gave, and no other. On hosts of `network.write`, only `git`'s fetch passes. Elsewhere, reads only | Tested. [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) for a write to a host that is not listed |
| C11 | My accounts, or an organization's data, used through the Claude login | The proxy adds it only to Claude Code's own calls and remote control's, and refuses connectors, cloud sessions and my other sessions. No repo or data of that organization enters a sandbox | Seen in F2 with a test proxy; tested in this one |
| C12 | An agent taken over in one sandbox instructing another, or a session of mine | Every sandbox and my own sessions refuse messages from other sessions; the tools are denied, and the proxy refuses the calls | The proxy's refusal seen in F2, the one on the receiving side not shown. Tested: the proxy's refusal, and the settings that deny the tools |
| C13 | A credential left behind by a `destroy` that failed | A manifest written before each resource is made; `destroy` runs again from it, and ends only once the GitHub token is refused: its owner alone can revoke it. `--force` goes on without, and says which one may still work | [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) for the wait on the GitHub token. Tested: a `destroy` stopped at each step, then run again |
| C14 | A sandbox, or the CLI's account, in doubt | `rebuild` with new identities; for the account, a recovery of its own: account made again, credentials rotated, the bot's tokens revoked | [Shown on 2026-12-27](docs/evidence/2026-12-27-purge-run.md) for `rebuild`; recovery: [Isolation](docs/plan.md#isolation) |

### GitHub

| # | Threat | Control | State |
|---|---|---|---|
| C15 | A push to `main`, or a change to the rules or settings | The bot has no role on the public repos it works on in the MVP (D15), and only Read on a private one (D16): `create` and each `start` refuse a token that shows more | In place here; GitHub's refusal seen in F3, and [shown on 2026-12-28](docs/evidence/2026-12-28-first-release-run.md), for a branch, a tag, `main` and a setting. Tested: a token that shows a role. [Shown on a private repo](docs/evidence/2026-12-28-role-raised-run.md): the next write refused once the role is raised; N6 says what remains. With my own account, N34 |
| C16 | Another branch pushed to, moved or deleted | Pushes only under `bot/<name>-<id>/`, read by the proxy in what `git` sends | [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) for the upstream and the fork's `main`. Tested: a branch of another sandbox, a tag. With my own account, [shown on 2026-12-30](docs/evidence/2026-12-30-own-account-run.md): a branch whose pull request is ready, a last commit whose `.github/` is not the one of the branch that its pull request goes into, and a pull request into a branch that the config does not name |
| C17 | My comments or descriptions edited, so that an agent obeys text I did not write | No role, so GitHub refuses it. Agents follow only what I wrote and nobody else edited | In place here ([AGENTS.md](AGENTS.md)); GitHub's refusal seen in F3. With my own account, N34 |
| C18 | The bot approving or merging, or pushing after my approval | No role; my review required, dismissed by a push; merges and approvals refused by the proxy; my merge pinned to the commit I read | Rules in place. [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) for an approval and a merge through the REST API, and [for a merge through GraphQL](docs/evidence/2026-12-27-second-full-run.md). [Shown on 2026-12-28](docs/evidence/2026-12-28-acceptance-run.md): on the scratch repo, its approval does not count, and a merge pinned to an older commit is refused. [Shown on 2026-12-29](docs/evidence/2026-12-29-install-guide-run.md): there too, a push after my approval takes it away. With my own account, N34 |
| C19 | A tag or a release made or changed, a binary swapped | Tags mine only, releases immutable, the release job behind my approval, binaries attested and checked before they are installed | In place, [seen on `v0.1.0`](docs/evidence/2026-12-28-first-release-run.md); the bot approving a run that waits is [refused by GitHub](docs/evidence/2026-12-28-acceptance-run.md), on the scratch repo |
| C20 | A dependency, a build tool or a check changed so that the attested binary does harm, or a leak passes | A pull request that touches them fails until I add a label on its last commit. The release job pins its own Go and never runs the repo's tasks or tools. `govulncheck`, few dependencies | In place |
| C21 | A rule of the proxy or of `cp` quietly weakened | Each refusal is a test that runs on every pull request, the code that reads hostile input is fuzzed, and I review | In place: a required check on three systems, and the fuzzing each night |
| C22 | A required check faked | Checks pinned to GitHub Actions as their source; commit statuses refused by the proxy | In place for the checks. A commit status: tested in the proxy, and [refused by GitHub](docs/evidence/2026-12-28-first-release-run.md) |
| C23 | A repo's secrets read by a pushed workflow | No `workflow` scope; secrets only in environments that need my approval | No secret here; the refused push seen in F3 |
| C24 | The bot's account used beyond its work: repos, forks, gists, invitations, settings of its fork, comments elsewhere | Only the writes on the proxy's list pass; in GraphQL, `createPullRequest` alone, on an upstream. `destroy` says what would outlast the token on its forks | [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) for a setting of its fork, and [for another mutation of GraphQL](docs/evidence/2026-12-27-second-full-run.md), and [for what `destroy` says](docs/evidence/2026-12-27-purge-run.md) of a deploy key, and [for four mutations of GraphQL and four ways to hide one](docs/evidence/2026-12-27-graphql-run.md). Tested: the other writes of the list |
| C25 | On a repo in fork mode, the bot starting a workflow | Its pull requests' workflows wait for my approval; no workflow here is started by a comment or a review | In place here. On a private repo, [shown on 2026-12-28](docs/evidence/2026-12-28-private-repo-run.md); N6 says what remains |
| C26 | An injection kept in a branch, coming back in another sandbox | Each sandbox pushes only to its own branches, `rebuild --purge` deletes them, and agents never continue another's | [Shown on 2026-12-27](docs/evidence/2026-12-27-purge-run.md) for the purge. Tested: a push to another sandbox's branch |

### The infrastructure

| # | Threat | Control | State |
|---|---|---|---|
| C27 | A change to the VPS, DNS, tunnels or cluster | Identities that only read. `apply` runs from `main`, behind my approval | To come (I1 to I3); each repo's own side |
| C28 | The bot starting the apply workflow | `/dispatches` refused by the proxy; the workflow waits for my approval and runs only from `main` | [Shown on 2026-12-28](docs/evidence/2026-12-28-acceptance-run.md), by the proxy and by GitHub |
| C29 | Write credentials read by agent-written code in a pull request's workflow | They live only in the protected environment; pull requests get read-only ones | [Shown on 2026-12-28](docs/evidence/2026-12-28-acceptance-run.md) on the scratch repo |

### What leaves, what comes back

| # | Threat | Control | State |
|---|---|---|---|
| C30 | My infrastructure's identifiers published by mistake | Every write and every URL checked against the forbidden values, a value exempt only toward the service it identifies, GitHub never. In my clones, my own hook; here, a check on IP addresses | Hook and address check in place. [Shown on 2026-12-27](docs/evidence/2026-12-27-graphql-run.md) for a push to GitHub: a file, a commit's message, a branch's name, and a line of a large file. Tested: URLs, headers, bodies, and values compressed or encoded |
| C31 | The forbidden-values list rebuilt by testing guesses | The first hit stops the sandbox's traffic until I look; the agent never learns which value | [Shown on 2026-12-27](docs/evidence/2026-12-27-first-full-run.md) for the stop and `resume` |
| C32 | A read turned into a two-way channel: WebSocket, HTTP/2 upgrade, a body | Refused off the write list; the proxy rebuilds each request | Tested |
| C33 | An injection kept across `rebuild` through the agents' setup | Its folders are outside the sandbox; what comes back enters them only as a diff I have read | Tested: only the folder and the instructions that the config names are copied in, and a folder that holds a login file is refused. The diff rests on me |
| C34 | A private repo's code sent out | In a sandbox for private repos: only the hosts of its config are read, and on GitHub only its repos, but for `gh`'s two archives and GraphQL's queries; none of the tools that reach the internet from Anthropic's side passes; the logins in GitHub's answers are taken out; the bot's role is checked before each write | [Shown on 2026-12-28](docs/evidence/2026-12-28-private-repo-run.md), and [for the role](docs/evidence/2026-12-28-role-raised-run.md). What stays open: N6, N8 and N12 |

## Not covered

Said plainly, so that nobody counts on it.

**Within what the sandbox may do**

| # | What remains |
|---|---|
| N1 | Everything the identities allow while the sandbox lives, through the proxy, on its own repos |
| N2 | What reading reveals: the infrastructure's layout. Never Kubernetes Secrets, an SSH key or a disk snapshot, but ConfigMaps, pod variables and logs can hold a secret |
| N3 | What the bot pushes to a public repo or to its fork of one is public at once, before any review |
| N4 | Data let out through a write identity, wherever what it writes can be read from outside or runs code with open internet |
| N5 | A branch the bot pushed can be read by any sandbox that lists that repo, until it is purged. Its commits can still be read after that, by who knows their hash |
| N6 | A private repo's `main` on GitHub Free, which has no rules there: the CLI accepts only those of an organization where the bot can only read, from a fork (D16, [tried on 2026-12-28](docs/evidence/2026-12-28-private-repo-run.md)): `main` then rests on that role, checked again before each write and when the sandbox uses GitHub an hour or more after the last check, and on workflows from forks getting no write token. The CLI cannot see how these workflows are set: an owner checks it. A role raised in the seconds after a pull request can let its workflow run without an approval, with the agent's code and open internet ([what was seen on 2026-12-28](docs/evidence/2026-12-28-role-raised-run.md)) |
| N34 | With my own account (`account: own`, D17), on a private repo of it on GitHub Free: only the proxy, and how the repo's workflows are set, keep the agent from `main`, tags, merging and marking ready, since my token can do all of it ([ADR 0004](docs/adr/0004-own-account.md)). A flaw in the proxy, or the token stolen from my machine, opens the repos that it names. The agent can also edit any comment or issue there, mine included, so C17 does not hold: there, agents are told to obey no text of GitHub but the one that I point to in the session, which is an instruction and not a lock. A workflow that is there already can run what it pushed, or obey its comment as mine: where GitHub gives that workflow a token that writes, the agent's code can push to `main` without the proxy. The [guide](docs/own-account.md) says how an owner keeps that token to reads; the CLI cannot see it |
| N7 | Without the `workflow` scope, local actions and the scripts that workflows call can still be changed. So no secret is within reach of a pull request, and where the bot is a collaborator, its runs are a way out |

**Ways out of the restricted network**

| # | What remains |
|---|---|
| N8 | Data leaked on purpose, encoded so that the check misses it: slowly through reads, or through any write; freely with `network.mode: open`. A sandbox for private repos reads only the hosts of its config, and a host that fetches what it is asked for, such as a module proxy, is a way out there too. The log shows hosts and lengths, not the data |
| N9 | An API that acts on a GET, with an attacker's login in the URL or a header |
| N10 | A `network.write` host marked `any: true` |
| N11 | Uploads the proxy cannot read, where the config lets them through (`network.unreadable: allow`). Without it, still a binary file under 4 KB sent in base64, unless it is a common archive: keys, signatures and icons look the same. Also a larger one cut in lines unlike those of PEM and MIME: a list of names looks the same. In a `git push`, also a value cut between a folder's name and the names in it |
| N12 | What the agents send to their providers: the conversation, so what they read, unchecked |
| N13 | Claude Code's telemetry and error reporting, left on because remote control needs them: the proxy passes only the feature flags, to Anthropic's own host, and refuses the uploads (F2) |
| N14 | What Claude runs on Anthropic's servers, such as web search, and the images and documents that a question gives by their address: it reaches the internet whatever the sandbox's network (F2). The proxy's log says that it was asked for. In a sandbox for private repos, the proxy refuses it |

**The Claude account**

| # | What remains |
|---|---|
| N15 | Cloud sessions, my other sessions, and the account's skills and plugins are refused by undocumented paths, which a Claude Code update may change. If they open again, a cloud session is a way out on my subscription, other sessions can be read, and changed skills can run as me where my own sessions share the account |
| N16 | Claude Code runs with its permission prompts off by default (F2): nothing asks before an agent deletes its own work or pushes to its own branches. The limits are the VM, its identities and the proxy |
| N17 | On an organization's account, its admins set Claude Code's policy, hooks included, in every sandbox |
| N18 | A break-in on my claude.ai account: every sandbox's sessions, with only its 2FA in the way where trusted devices are not required |

**My side**

| # | What remains |
|---|---|
| N19 | An escape from the VM through a flaw of the hypervisor: the strongest wall here |
| N20 | A flaw in the proxy: it runs on my machine, reads the sandbox's traffic, and shares the CLI's account with its keychain and the forbidden-values list. What it installs there outlives every `rebuild` |
| N21 | The identity-making credentials, if a flaw in the CLI or the proxy reaches them while they are unlocked |
| N22 | A gap in how the proxy reads GitHub's GraphQL: a mutation taken for a query, or tied to an upstream by mistake |
| N23 | A dependency compromised upstream, beyond what `govulncheck` and few dependencies catch |
| N24 | A new version of `sbx` adding its Docker login to requests from inside: 0.57.0 does not |
| N25 | Hosts reachable only through a VPN of my machine, if one is up: the proxy refuses addresses by type, not by route. `create` and `start` only warn, and one is not seen when it comes up later, shows no network interface, or looks like a real card under a name that the CLI does not know |
| N26 | Whatever trusts my public IP alone trusts the sandboxes too |
| N27 | What a file copied out does once I open it |
| N28 | A secret I put in an agent's setup folder: readable inside. The CLI only refuses the agents' login files |
| N29 | Transcripts changed by root in the VM before they are collected |
| N32 | A sandbox's proxy password and port, the same for its whole life since the VM is made with them. If the proxy dies while the VM runs, a program of another account of my machine can take the port: the sandbox cannot start meanwhile, and that program reads and answers its plain HTTP, and reads the password. With it, until the sandbox is destroyed, it can use the sandbox's network, its write identities and its agents' logins through the proxy, but not copy them |
| N33 | A sign-in to Claude typed inside the VM, as after `/login`: its link and its code are then the VM's, and enough to sign in elsewhere. I only use the link that `create` or `start` gives, outside |

**People**

| # | What remains |
|---|---|
| N30 | Web pages, issues and repos as a source of prompt injection |
| N31 | Harmful content in a pull request that I approve: everything merged gets applied, so my review is the boundary |
