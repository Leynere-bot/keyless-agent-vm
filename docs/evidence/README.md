# Evidence

What was tried for real, and what was seen, so that someone else can check a claim of this project or try it again.

| Claim | Its evidence | Where |
|---|---|---|
| The code does what it says | The tests in CI, on the exact commit | The pull request, under "Evidence" |
| A bug is fixed | A test that failed before the fix, and passes after | The pull request, under "Evidence" |
| It works on a real sandbox | A run, step by step | A page here |
| A protection holds | The attack, tried, and its refusal | A page here, linked from the [threat model](../../THREAT_MODEL.md) |
| A choice of design | The trial behind it | Its [ADR](../adr/) |

Pages:

- [2026-12-27, first full run](2026-12-27-first-full-run.md): from `create` to `destroy`, with a task from the Claude app
- [2026-12-27, the ways around the proxy](2026-12-27-ways-around-the-proxy.md): the check at each start, on a sandbox closed, then opened on purpose
- [2026-12-27, second full run](2026-12-27-second-full-run.md): the same check made by `create` and `start`, a merge through GraphQL, and secrets searched after the work
- [2026-12-27, purge](2026-12-27-purge-run.md): `rebuild --purge` on the real GitHub, and a deploy key added to the fork by hand
- [2026-12-27, lookups](2026-12-27-lookups-run.md): the names that my machine looks up on its network, listened to from a sandbox
- [2026-12-27, GraphQL and pushes](2026-12-27-graphql-run.md): what passes through GitHub's GraphQL, a forbidden value in a push, and a push of 100 MB
- [2026-12-28, a private repo](2026-12-28-private-repo-run.md): the work from a private fork, what would let the code out, and a sandbox for a public repo beside it
- [2026-12-28, a role raised](2026-12-28-role-raised-run.md): the bot's next write refused once its role is raised, and a limit that stays
- [2026-12-28, the first release](2026-12-28-first-release-run.md): built from its tag, checked, installed, and what GitHub refuses the bot here
- [2026-12-28, the acceptance](2026-12-28-acceptance-run.md): that release at work, on this project and on the scratch repo, and what is refused
- [2026-12-29, the install guide](2026-12-29-install-guide-run.md): from a new Windows account to a pull request by the bot, what failed in the guide, and a push that takes my approval away
- [2026-12-30, my own account](2026-12-30-own-account-run.md): a private repo worked on with my account, what is refused there, and a pull request that no longer changes once it is ready

The runs made before this folder are told in their pull requests (#16, #21). The trials F1 to F3 stay in their ADRs.

## Rules

1. **One page for each run**, named `<yyyy-mm-dd>-<subject>.md`. It is not rewritten later: a new run gets a new page, and the old one a line that links to it.
2. **Failures stay**, once rule 5 lets them be published, and so does what was not checked.
3. **A refusal needs its control**: the same request where it must pass, or the same search on something it must find. Otherwise a broken check looks like a protection.
4. **Say where it was seen from.** The VM is not trusted, its own reports included: a protection is shown by what the proxy, the runtime or GitHub says, not only by what the agent says.
5. **Short extracts, never a whole log**, and every page goes through the [publishing checklist](../publishing-checklist.md) first. A protection that failed is published only once it is fixed, with both runs, or once its limit is accepted and written in the threat model. Until then, only the owner is told.

## Images

Text first: it can be searched, compared and copied. A screenshot is for what text cannot show, such as the sandbox in the Claude app.

- Three for a page at most, in `docs/evidence/images/`, each named after its page.
- Cropped to the part that counts. What must stay private is cut out or covered with a solid block, never blurred, and the file's metadata is removed.
- A sentence under each one says what it shows, and the page still makes sense without it.
- I look at each one before it is pushed: no scan reads an image, and it stays in the history. An agent in a sandbox adds none, since its proxy refuses what it cannot read: it says which one is missing, and I add it.

No video here: it is hard to check, and one frame can show too much. The demo of the README is for presenting the project, not for proving it.

## Template

```markdown
# <What the run shows, in one sentence>

- **Claim**: <C.. of the threat model, or the entry of the plan>
- **Date**: <yyyy-mm-dd>
- **Commit**: <hash on main, or the pull request and its head commit>
- **Versions**: <OS, runtime, agent, and what else matters>
- **Run by**: <me, or an agent in a sandbox>

## How to do it again

<The commands, with placeholders, or the script of this repo and its options>

## Results

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| 1 | <what was tried> | <what must happen> | <what happened> | <proxy, runtime, GitHub, VM> | pass, fail or not run |
| 1c | <control of 1> | | | | |

## Extracts

<The few lines that prove a row, with its number>

## Not checked

<What this run does not show, and why>
```
