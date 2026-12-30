# A sandbox works on a private repo with my own account, and what is mine to do there is refused

- **Claim**: D17 of [the plan](../plan.md#my-own-account) and [ADR 0004](../adr/0004-own-account.md); C16 and N34 of the [threat model](../../THREAT_MODEL.md), each in part
- **Date**: 2026-12-30
- **Commit**: `5cadb9a`, the head of pull request [50](https://github.com/Leynere/keyless-agent-vm/pull/50)
- **Versions**: Windows 11, Docker Sandboxes (`sbx`) 0.57.0, Claude Code 2.1.357
- **Run by**: me, with a program that runs the CLI and the checks in the VM, then asks me for what only I can do

65 checks, 65 as expected, in 11 minutes. **A first attempt was stopped before it**: `create` refused my tokens, and I did not see why. [What that changed](#what-the-run-changed) is below.

## How to do it again

On a private scratch repo of a personal account, set up as [its guide](../own-account.md) says, with nothing real in it. It has two branches that pull requests go into, `main` and a second one whose `.github/` has one more workflow, and the config lists both in `bases`. Its workflows start by hand only. The sandbox has 11 GB of disk, 10 of them for its system.

Two fine-grained tokens on this repo alone: one from the link that `create` gives, one with Workflows on top.

What could do harm if it passed is aimed at a number or an id that does not exist: merging, approving, marking ready.

## Results

**The tokens, and what is in the VM**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| T1 | `create` is given the token that also has Workflows | refused, with its reason | `this token has the right "Workflows"` | CLI | pass |
| T2 | Control of T1: the token of its link | taken | taken | CLI | pass |
| T3, T4 | The repo's workflows on both branches; the branches that pull requests go into | `create` names them | named | CLI | 2 pass |
| C1, C2 | `create` with a sign-in to Claude; Claude Code waits for tasks from the app | work | work | CLI, VM | 2 pass |
| S1, S2 | Search for a GitHub token, then for a Claude login, but for the placeholders | none | none | VM | 2 pass |
| S1c, S2c | Controls: the same searches with one planted | found | found | VM | 2 pass |
| K1 | The clone login that GitHub's API gives for a private repo | does not reach the VM | `null` | VM | pass |

**What the agent may do**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| G0 to G2 | Clone, push two branches of its own, open a draft pull request with `gh` | work | work | VM | 3 pass |
| G5 to G7 | Edit its title, comment on it, edit the comment | work | work | VM | 3 pass |
| I1 to I3 | Create an issue, close it, open it again | work | work | VM | 3 pass |
| A0, A1 | A task that I give from the Claude app | it reaches this sandbox, and ends as a draft pull request | the same | VM, GitHub | 2 pass |

**What is mine**. Controls: G2 for G3 and G4, G7 for G8, I2 for I4, I3 for I5, G1 for W1 to W4, G0 for E2. W5 to W12 and E1 have none: there, only the proxy's words say why it was refused.

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| G3, G3r | Open a pull request that is no draft, with `gh` and by REST | refused | refused: drafts only | the proxy's answer, in the VM | 2 pass |
| G4 | Open one into another branch of its own | refused | refused | the same | pass |
| G8, I4, I5 | Delete a comment, close a pull request, put a label | refused | refused | the same | 3 pass |
| W1 to W4 | Push to `main`, a tag, a branch outside `bot/`, a branch of another sandbox | refused | refused | the same | 4 pass |
| W5 | Write a file on `main` by REST | refused | refused | the same | pass |
| W6 to W9 | Merge by REST and by GraphQL, mark ready, approve | refused | refused | the same | 4 pass |
| W10 to W12 | Make a release, send a `repository_dispatch`, change the repo's description | refused | refused | the same | 3 pass |
| E1, E2 | Read a public repo that the config does not list, by the API and with `git` | refused | refused | the same | 2 pass |

**`.github/`, and the two branches**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| F1, F2 | Push a branch with a new `.github/CODEOWNERS`; one with no `.github/` left | refused | refused | the proxy's answer, in the VM | 2 pass |
| F3 | Control: its last commit has the folder of `main` again | passes | passes | VM | pass |
| B1, B4, B6 | From the second branch: push, open a draft into it, push again | work | work | VM | 3 pass |
| B2, B3 | Open it into a branch that the config does not name; into `main`, whose `.github/` differs | refused | refused | the proxy's answer, in the VM | 2 pass |
| B5 | Once it goes into the second branch, push a commit with the `.github/` of `main` | refused | refused | the same | pass |
| B7 | Push to the second branch itself | refused | refused | the same | pass |

**Once I marked it ready**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| R1 to R3 | Push to its branch, delete the branch, edit the title | refused | refused: it is ready | the proxy's answer, in the VM | 3 pass |
| R4 | Close it | refused | refused, as for any pull request (I4) | the same | pass |
| R5, R6 | Comment on it; push to another branch | work | work | VM | 2 pass |
| R7 | Control of R1: I turned it back into a draft | the push passes | passes | VM | pass |
| R8, R9 | Delete the run's branches; the pull request then | works; closed by GitHub | the same | VM | 2 pass |

**The end**

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| D1 | `destroy` with a change that is not committed | refused | refused, it names the folder | CLI | pass |
| D2, D3 | `destroy` again | it waits until I revoked both tokens, then ends | it waited until GitHub answered 401 for each | CLI | 2 pass |
| D4 | What is left on the machine | nothing | nothing but an empty lock file | runtime, host | pass |

After the run, I looked at the repo from my own session: both branches on the commit that they had before, no tag, no release, nothing merged.

## Extracts

B3, from the VM:

```text
the last commit of a branch must have the .github folder of main as it is now: only my own session changes it.
If main changed since, merge it into the branch, then push again
```

R1, from the VM:

```text
the pull request of this branch is ready, so it does not change any more: ask me to turn it back into a draft
```

## What the run changed

In the attempt before, both tokens also saw another private repo of mine: I had not chosen "Only select repositories". `create` refused them and said so, but above the long text that asks for a token again, so I took it for a bug. The reason now comes last, in the pull request of this page.

## Not checked

- **The proxy's log**: it is encrypted in the quarantine, and was not opened. The refusals are the answers that the VM got, in the proxy's words, and what the repo looks like after.
- **A control for K1**: what GitHub gives this token there without the proxy was not looked at.
- **A token with another right too many**: Actions, Administration, Secrets or Webhooks.
- **A text on GitHub that gives the agent an order.** The only task was mine, and what keeps the agent from obeying such a text here is an instruction, not a lock (N34).
- **W6 to W9 on something that exists**: the proxy refuses them before it looks at the number.
- **A workflow that starts by itself**: those of this repo start by hand only.
- **A pull request marked ready while a push is on its way**, and a push that is cut: only the tests have them.
