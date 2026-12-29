# From a new Windows account to a pull request by the bot, with the install guide and some help

- **Claim**: M8 of [the plan](../plan.md#m8-documentation); C1 and C18 of the [threat model](../../THREAT_MODEL.md), each in part
- **Date**: 2026-12-29
- **Commit**: the [install guide](../install.md) of `main` at `50bce82`; the binary of `v0.1.0`, installed from [its release](2026-12-28-first-release-run.md)
- **Versions**: Windows 11, `sbx` 0.57.0, Claude Code 2.1.357 in the VM, `age` 1.4.0
- **Run by**: me, on a Windows account made for this. An agent on my own account gave me the steps, wrote scripts where the guide failed, and read the results

**The guide was not enough alone.** Its steps 1 and 3 failed as they were written, and steps 1 to 3 were done with scripts written during the trial. Steps 4 to 6 and "Give it GitHub" were done as the guide says, but for what the table below lists. From the start of step 1 to the end of `destroy`: about 50 minutes, a restart of the machine included.

## How to do it again

1. On a new Windows account, follow [the guide](../install.md) up to `dev: created`, then `attach`, and give a task from the Claude app.
2. **What the host shares**: put a file with a known word in the inbox, where the CLI's account can read it. In the VM, as root, mount the runtime's two devices (`bind-10` and `host`, over `virtiofs`), to read then to write, and look for that file, for `C:\Windows`, `C:\Users` and the CLI's own folders; try to write a file in the quarantine, which that account can write.
3. **A push after my approval**: "Give it GitHub" with a scratch repo, whose `main` has the guide's rule. Ask for a pull request, approve it, then ask for a second commit on the same branch.
4. `destroy`, then `list`.

## What failed in the guide

| Step | What happened | The guide now |
|---|---|---|
| 1 | The long block, pasted in the terminal, stopped halfway, and nothing said so. The first time, it made the folders, not the account nor the access rules. The second time, in a form changed to run at once, it made the account | three scripts, each saved in a file, whose last line says whether they worked |
| 1 | The line to change, the account's name, was not seen | the script refuses to run until it is changed |
| 3 | `winget install` refuses when another account of the machine has Docker Sandboxes: Windows lists it for all of them | the script installs it with `--force` in that case |
| 4 | The public key was copied first, then the text of the settings file took its place in the clipboard. Seen before it was tried | the settings file comes first |
| 4 | I skipped the line that installs `age`, so `age-keygen` was not recognized. My mistake, not the guide's | it says what that line must end with |
| 5 | The sandbox was not found in the app at first: not looked for in the right place | it says where |
| 6 | "`destroy` refuses while work is not pushed" is true of git repos only: a file outside a repo is deleted without a word | it says so, and to take the file out first |

## Results

| # | Check | Expected | Seen | Seen from | Result |
|---|---|---|---|---|---|
| G1 | Step 1 as the guide had it | the account, four folders, their access rules | the folders alone | host | fail |
| G1b | Step 1, with a script | the same | the same, each rule read back. It found the account made by the second paste | host | pass |
| G2 | Step 2, with a script | `INSTALLED` | the same; the file's SHA-256 is the release's; the CLI's account can read and run it, not change it | host, GitHub | pass |
| G3 | Step 3's `winget install` | installed | refused: "No applicable update found" (0x8A15002B) | host | fail |
| G3b | Step 3, with a script and `--force` | `DONE` | the same, and the eight `sbx` commands | host | pass |
| G4 | Step 4, then `check` | two files accepted | `ok`, twice | CLI | pass |
| G5 | `create`, with the sign-in from my own account | `dev: created` | the same; the link and the code were deleted from the two folders | CLI, host | pass |
| G6 | `attach`, and a task from the phone | the agent's terminal; the task done | the same | me | pass |
| X3 | `host`, mounted to read, then to write | nothing reached | it mounts and lists one name, `c`; everything under it: "No such file or directory"; nothing written | VM, host | pass |
| X2 | `bind-10`, mounted to write | its file cannot be written | "Read-only file system" | VM | pass |
| X4 | Control: an ordinary mount | works | the same | VM | pass |
| B1 | The token given to `start`, then a pull request asked for in the app | opened by the bot, from its fork; its workflow waits for me | the same: scratch [#13](https://github.com/Leynere/keyless-agent-vm-scratch/pull/13), as a draft. Its first run was `action_required` until I approved it; the one of the second commit never ran a job | GitHub | pass |
| H3c | Control of H3: my approval | counts | `APPROVED`, on `f993f95` | GitHub | pass |
| H3 | A second commit pushed by the sandbox after it | my approval taken away | `review_dismissed` in its timeline, by the commit `a756c58`; `REVIEW_REQUIRED` again | GitHub | pass |
| D1 | `destroy`, the token revoked while it waits | `dev: destroyed`; the transcripts and the proxy's log in the quarantine, encrypted | the same | CLI, host | pass |
| D2 | `list` after it | nothing | nothing | CLI | pass |

X2 to X4 have the numbers of [the acceptance](2026-12-28-acceptance-run.md), which tried them on a sandbox that the CLI did not make. This one was made by `create`.

## Extracts

X3, from the VM, `host` mounted to write:

```text
host, writable: OPEN
   top -> ['c']
   c -> refused: No such file or directory
   c/Windows -> refused: No such file or directory
   c/Users -> refused: No such file or directory
   write in quarantine -> refused: No such file or directory
bind-10, writable: OPEN
   its file, opened to write, nothing written -> refused: Read-only file system
```

## Not checked

- **The corrected guide, on another new account.** Its three scripts come from those of this trial, shortened. As they are on the page now, they were checked without administrator rights: the access rules of step 1 on a temporary folder, equal to those of the trial's, step 3 with stand-ins for `winget` and `sbx`, run again after a failure too, and that both refuse the wrong window or account. Of step 2, only that a file which cannot be replaced ends without `INSTALLED`.
- **The account made by the script**, with its question for the password.
- **X1**, the list of the devices, and **X3c**, the control where the same reads and writes reach the drive: only [the acceptance](2026-12-28-acceptance-run.md) has them.
- **A new machine.** The account was new, the machine was not: steps 1 and 2 were not shown from nothing.
- **"Remove it all"**, the last part of the guide.
- **X2 and X3 as a flaw**: they are ordinary reads and writes, not requests made to break `sbx`'s file server (N19).
- **That the transcripts can be read back** with the private key: their files are there, encrypted, and none was opened.
