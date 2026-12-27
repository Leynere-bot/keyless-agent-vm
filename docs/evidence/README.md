# Evidence

What was tried for real, and what was seen, so that someone else can check a claim of this project or try it again.

| Claim | Its evidence | Where |
|---|---|---|
| The code does what it says | The tests in CI, on the exact commit | The pull request |
| A bug is fixed | A test that failed before the fix, and passes after | The pull request |
| It works on a real sandbox | A run, step by step | A page here |
| A protection holds | The attack, tried, and its refusal | A page here, linked from the [threat model](../../THREAT_MODEL.md) |
| A choice of design | The trial behind it | Its [ADR](../adr/) |

There is no page yet: the first one comes with the first full run of the CLI on a real sandbox. The trials F1 to F3 stay in their ADRs.

## Rules

1. **One page for each run**, named `<yyyy-mm-dd>-<subject>.md`. It is not rewritten later: a new run gets a new page, and the old one a line that links to it.
2. **Failures stay**, and so does what was not checked.
3. **A refusal needs its control**: the same request where it must pass, or the same search on something it must find. Otherwise a broken check looks like a protection.
4. **Say where it was seen from.** The VM is not trusted, its own reports included: a protection is shown by what the proxy, the runtime or GitHub says, not only by what the agent says.
5. **Short extracts, never a whole log**, and every page goes through the [publishing checklist](../publishing-checklist.md) first. A protection that failed is published only once it is fixed, with both runs.

## Template

```markdown
# <What the run shows, in one sentence>

- **Claim**: <C.. of the threat model, or the entry of the plan>
- **Date**: <yyyy-mm-dd>
- **Commit**: <hash>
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
