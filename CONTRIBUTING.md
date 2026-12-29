# Contributing

This is a personal project: I answer when I can, and may close a pull request that does not fit the [plan](docs/plan.md). For anything larger than a fix, open an issue first. A vulnerability never goes in an issue: see [SECURITY.md](SECURITY.md).

## Set up

With [mise](https://mise.jdx.dev) active in your shell:

```bash
mise install && task setup   # the pinned tools, and the git hooks
task lint                    # every hook, as CI runs them
task test                    # needs a C compiler, for the race detector
```

No test needs Docker Sandboxes, a login or the network. Those on the real `sbx` run only with `KAV_REAL_SBX=1`, on a machine set up as [the guide](docs/install.md) says: they make and delete a VM.

## Rules for a pull request

- **One subject**, small enough to be read in one go, with an "Evidence" section: each claim, the command or the CI run that shows it, and what was not checked.
- **Refuse by default.** What a rule does not name is refused. A refusal says what to do instead, and never repeats a secret.
- **A rule comes with its tests**: one that shows the refusal, and one that shows what must still pass. Code that reads hostile input gets a fuzz target.
- **The standard library first.** A new dependency, tool, check or agent instruction needs my label on the pull request, so CI is red until then.
- **No real identifier**, in code, tests, commits or text: use the placeholders of the [checklist](docs/publishing-checklist.md).
- **The workflows of a pull request from outside wait** for my approval, each time.

Agents follow [AGENTS.md](AGENTS.md) too. Whoever sends their work has read it, and answers for it.

## Write an adapter

An adapter holds all that is specific to one service. The core keeps the config, the lifecycle, the proxy and the copies. It should name no service, and still does in the places listed below. The full contract of each kind is in [Adapters](docs/plan.md#adapters). This is where each one plugs in today.

| Kind | Exists | Where |
|---|---|---|
| Runtime: makes the VMs | Docker Sandboxes | `internal/runtime/sbx` |
| Agent: works in the VM | Claude Code | `internal/agent/claudecode` |
| Identity: a login to a service | GitHub | `internal/identity/github` |
| Secret store: gives the keys that make identities | none yet | `internal/secrets` |

Only the runtime has a Go interface. The others have one adapter or none, and the second one of a kind brings the interface that both need: propose it in the issue before you write the rest.

**Every adapter** starts with a trial on the real service: what it does, and not only what its documentation says. An [ADR](docs/adr/) records it. Then come the [schema](schema/) of its part of the config, the code, and a stand-in of the service for the tests, which answers as the real one was seen to.

### A runtime

Fill `runtime.Runtime` in [`internal/runtime/runtime.go`](internal/runtime/runtime.go); `sbx` is the example. What matters most:

- **`Create` shares nothing of the host**: no folder, socket, SSH agent or store. The VM reaches one port, its own of the proxy, over IPv4 and IPv6.
- **`Audit` reads from outside** what the VM shares and where its traffic goes, and refuses what it does not know, a new field included. What the VM says of itself proves nothing.
- **`Escape` tries from inside** to get out without the proxy, and fails if it can.
- **`Check` refuses** any version but the pinned one, and a config that the runtime cannot honor.
- **`Delete` can run twice.**

It is chosen in [`cmd/keyless-agent-vm/manage.go`](cmd/keyless-agent-vm/manage.go), where `sbx` is the only one today, and named in `runtime` of the [schema](schema/sandbox.schema.json).

### An agent

`internal/agent/claudecode` is the example. It gives:

- **An install** at a pinned version, checked against its published checksum, with the agent's own updater off, and security settings that rank above the user's.
- **A sign-in and a logout** outside the VM. The VM gets placeholders, and the proxy swaps them.
- **Its rules**, a `proxy.Rule` for each host that it calls ([`internal/proxy/rules.go`](internal/proxy/rules.go)): the calls that its work needs, measured, and nothing else. Any login sent from inside is removed.
- **A start** in its own `tmux` window (`agent.Run.Window`), only once the self-test has passed.
- **What it leaves**: where its transcripts are, and which login files must never be copied in.

It is wired in:

- `internal/config`: its entry of the config;
- [`internal/setup`](internal/setup/setup.go), for the VM, and [`internal/gate`](internal/gate/serve.go), for the proxy;
- [`internal/sandbox/sandbox.go`](internal/sandbox/sandbox.go): its kind in the manifest, and where its owner ends its login by hand;
- `cmd/keyless-agent-vm/manage.go`: its transcripts, and its logout at `destroy`.

### An identity

`internal/identity/github` is the example. It gives:

- **A credential for each sandbox**, with the smallest scope and an end date. It is refused if it opens more than the config asks for.
- **Its rules** in the proxy: every way that the service takes a login is stripped, then the sandbox's own is added. For a service that only reads, no write passes.
- **A revocation** at `destroy`, which ends only when the service refuses the credential.

What it makes outside the VM is written in the manifest before it is made, so that `destroy` finds it after a crash. It is wired in the same places as an agent, but for the transcripts.

### A secret store

It gives the CLI a key that makes identities, one item at a time: a separate vault with only what the CLI uses, opened by hand, never written on the disk nor sent to a VM. Nothing uses one yet: the first comes with [the Cloudflare identity](docs/plan.md#i1-cloudflare-identity).
