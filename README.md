# keyless-agent-vm

VMs where AI coding agents have full control (root, Docker, any tool they install) while holding no key: every identity's login stays in a proxy outside the VM, which adds it only to requests for its own service (the agent's own login too).

**Status: early stage.** The CLI makes, starts and destroys a sandbox with Claude Code in it. The design and the work are in [docs/plan.md](docs/plan.md); its stages are the milestones and its entries the issues.

**Built for my own use, shared as is.** No support is promised, and issues or pull requests from others may go unanswered.

## What it aims at

- **A sandbox VM not tied to a project**: long-lived, rebuilt in one command, several side by side. Built for Windows (Home included); macOS and Linux are meant to work but untested.
- **On an existing VM runtime**: Docker Sandboxes, chosen after a trial ([ADR 0001](docs/adr/0001-runtime.md)); Multipass stays the fallback.
- **Agents ready at start**: Claude Code running under remote control, driven from claude.ai or the phone.
- **Identities of its own, none inside the VM**: a GitHub bot account working from its own fork, with a token per sandbox, and read-only Cloudflare, OVH and Kubernetes access; each credential is created for the sandbox, revoked when it is destroyed, and held and added by the proxy.
- **A restricted network by default**: reads (GET and HEAD) anywhere, other methods only to the hosts of the sandbox's identities, the agents' providers and hosts listed per sandbox, every write checked against a list of values that must never leave, except what goes to the agents' providers.

It will need a paid Claude plan, since remote control requires one, and a free Docker account; the host requirements are in the plan's [Size and host](docs/plan.md#size-and-host).

Why not an existing tool: none found combines a VM on any OS, agents already under remote control, and identities created and revoked with the sandbox; the survey is in the plan's [What already exists](docs/plan.md#what-already-exists).

A sandbox can work on a private repo too: [what its owner sets up](docs/private-repos.md).

What it protects, what is built so far, and what it does not cover are in [THREAT_MODEL.md](THREAT_MODEL.md).

## Releases

A [release](https://github.com/Leynere/keyless-agent-vm/releases) holds a binary for Windows, Linux (both amd64) and macOS (arm64), built by [this workflow](.github/workflows/release.yml) from a tag that only I can make, with GitHub's attestation of it. Check a binary before you run it, with [GitHub's CLI](https://cli.github.com) and no login:

```bash
gh attestation verify <binary> --bundle attestation.jsonl --repo Leynere/keyless-agent-vm \
  --signer-workflow Leynere/keyless-agent-vm/.github/workflows/release.yml \
  --source-ref refs/tags/<tag> --deny-self-hosted-runners
```

Then keep it in a folder that only an administrator can write.

## Working on it

With [mise](https://mise.jdx.dev) active in your shell: `mise install`, `task setup`, then `task lint` and `task test`. Agents follow [AGENTS.md](AGENTS.md). A sandbox config is described by its [schema](schema/sandbox.schema.json) and an [example](examples/dev.yaml), and checked with `keyless-agent-vm check <file>`.

## Security

See [SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE).
