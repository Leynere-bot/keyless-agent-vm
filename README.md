# keyless-agent-vm

A VM where an AI coding agent has full control (root, Docker, any tool it installs) and holds no key. Its logins, to Claude and to GitHub, stay in a proxy outside the VM, which is its only way out.

```powershell
keyless-agent-vm create dev
```

One command, and Claude Code waits for tasks in the Claude app, on the web and on the phone. [Install it](docs/install.md) first.

**Status: early stage.** It works, from `create` to `destroy`, on Windows 11 with Docker Sandboxes and Claude Code: [what was tried, and what was seen](docs/evidence/README.md). macOS and Linux are built and tested in CI, and nobody has run a sandbox there.

**Built for my own use, shared as is.** No support is promised, and issues or pull requests from others may go unanswered.

## The problem

A coding agent is useful when it can install, run and break things. On your machine, it does so with your files, your SSH keys and your logins. It also reads web pages, issues and code that somebody else wrote, and one of them is enough to make it work for an attacker.

A container or a VM protects the machine. It does not protect the keys that you put in it so that the agent can work: whoever controls the agent can copy them.

## How it works

```text
your machine                                          internet
┌──────────────────────┐      ┌───────────────────┐
│ VM                   │      │ proxy             │──> Claude     + the login
│ the agent is root    │─────>│ holds the logins, │──> GitHub     + the bot's token
│ and has placeholders │ only │ checks each       │──> elsewhere    read only
│ in place of logins   │ way  │ request           │──X your network, your machine
└──────────────────────┘ out  └───────────────────┘
```

- **The VM** is made by [Docker Sandboxes](docs/adr/0001-runtime.md), with no folder of yours in it. It lives as long as you want, and `rebuild` makes it again.
- **The proxy** adds a login only to a request for its own service, and only if the request is on a list: the agent can push to its own branches and open a pull request, not merge it.
- **The agent works on GitHub as a bot**, an account with no role on your repos: you review and merge.
- **At the end**, `destroy` collects the transcripts, encrypted, and ends only once each login is refused.

## What it protects

I assume that the agent can be taken over at any time. The main threats, and what stops each:

| Threat | What stops it |
|---|---|
| Your files and keys are read | A VM with nothing of yours in it, checked from outside at each start |
| Your machine or your local network is attacked | One port open to the VM, its proxy's, which refuses private addresses |
| A login is copied, and used elsewhere | None is in the VM. Each is revoked at `destroy` |
| Your code is changed without you | The bot cannot push to `main` or merge, and its approval counts for nothing. With your repo set as [the guide](docs/install.md#give-it-github) says, its workflows wait for you |
| An infrastructure's address or name is published | Every write, but what goes to Claude, is searched for your list of forbidden values. One found stops the network |
| Data is sent to an attacker's site | Reads only, but for the services of the sandbox. This one is partial: see below |

The [threat model](THREAT_MODEL.md) has the whole list, with the state of each control and the run that shows it.

**Not covered**, among others:

- **Data leaked on purpose**, encoded and hidden in reads. With a private repo, only the hosts that you list are read.
- **What the agent sends to its provider**: the conversation, so all that it reads.
- **What the bot pushes** is public at once on a public repo, before your review.
- **Harmful code in a pull request that you approve.** Your review is the boundary.
- **A flaw in the hypervisor, or in this proxy**, which runs on your machine, under an account of its own.

## What it needs

- **Windows 11**, Home included, on a 64-bit Intel or AMD processor with virtualization turned on. Not inside another VM.
- **Memory**: 8 GB for one sandbox with an agent alone, 16 GB if it runs Docker work such as k3d. One with 2 GB took about 740 MB of the host's memory idle, and 1.1 GB with Claude Code waiting.
- **Disk**: an SSD with room for the size you give each sandbox, and for `sbx`'s image: 21 GB for an agent alone, 30 to 40 GB with Docker work. `system: 10G` in its config brings the first down to 11 GB, enough for [a short run](docs/evidence/2026-12-30-own-account-run.md); longer work was not tried in it. It is used as the sandbox fills up: 340 MB with Claude Code installed.
- **Administrator rights once**, to turn on the hypervisor, install, and make a Windows account for the CLI.
- **Accounts**: a paid Claude plan, which remote control asks for, and a free Docker account. For GitHub, a free account for the bot.

macOS 14 on Apple silicon and Linux with KVM should do: Docker Sandboxes runs there.

## Commands

| Command | What it does |
|---|---|
| `create <name>` | Makes the sandbox of `<name>.yaml` |
| `attach <name>`, `shell <name>` | The agent's terminal, or one of yours |
| `cp in`, `cp out` | Copies a file in, or a file or a folder out, with checks |
| `stop <name>`, `start <name>` | Its disk is kept |
| `resume <name>` | Opens its network again, after a forbidden value |
| `rebuild <name>` | A new VM and new logins. `--purge` deletes what it pushed too |
| `destroy <name>` | Ends the logins, then deletes it |
| `list`, `check <file>` | What exists, and whether a config is right |

A sandbox can [work on a private repo](docs/private-repos.md) too, or on [one of your personal account](docs/own-account.md), with weaker protection.

## Why another tool

None found on 2026-12-18 combined a VM on Windows, macOS and Linux, agents reached from the phone, and logins made and revoked with the sandbox. [What already exists](docs/plan.md#what-already-exists) lists them, Docker Sandboxes first, which this project is built on.

## Releases

A [release](https://github.com/Leynere/keyless-agent-vm/releases) holds a binary for Windows, Linux (both amd64) and macOS (arm64), built by [this workflow](.github/workflows/release.yml) from a tag that only I can make, with GitHub's attestation of it. Check a binary before you run it, with [GitHub's CLI](https://cli.github.com) and no login:

```bash
gh attestation verify <binary> --bundle attestation.jsonl --repo Leynere/keyless-agent-vm \
  --signer-workflow Leynere/keyless-agent-vm/.github/workflows/release.yml \
  --source-ref refs/tags/<tag> --deny-self-hosted-runners
```

Then keep it in a folder that only an administrator can write. The [install guide](docs/install.md) does both.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build it, and how to add a runtime, an agent, a service or a secret store. The design and what is left are in [the plan](docs/plan.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE).
