# ADR 0004: a sandbox that works with its owner's own GitHub account

- **Status**: accepted on 2026-12-29
- **Decides**: how a sandbox writes to a private repo of a personal account (D17), where the bot of [ADR 0003](0003-github-identity.md) cannot have the Read role alone
- **Tested**: on 2026-12-29, on a private scratch repo of a personal account on GitHub Free, with a fine-grained token used by a script: no sandbox and no proxy, so the refusals below are GitHub's own

## Context

The bot can only read the repos it works on, so GitHub itself refuses most of what an agent should not do. On a private repo of a personal account, GitHub has no such role: a collaborator can always write. Moving each repo to an organization solves it, and stays the stronger choice. I do not want an organization for my own repos.

A token of my own account acts as me, and GitHub Free has no rulesets on a private repo: nothing there tells an agent from me.

## Decision

1. **`account: own` in a sandbox's config**, for private repos of that account only. The bot stays the default, and the only choice for public repos.
2. **A fine-grained token**, never a classic one, on repos that I name one by one, with write on contents, issues and pull requests, and nothing else. `create` and `start` refuse a token that sees another private repo, or that has one of the rights that they try: Workflows, Actions, Secrets, Webhooks, Administration.
3. **The agent pushes to the repo itself**, on branches named `bot/<name>-<id>/<topic>` alone. No tag, and no other branch.
4. **The proxy refuses the rest**: merging, marking ready, reviews, labels, releases, `repository_dispatch`, starting a workflow, settings. It lets through a pull request opened as a draft, comments, and the title, the text and the state of an issue.
5. **Pull requests go only into the branches that the config names**, repo by repo (`bases`), or into the default branch. So one can go into `dev`, and the config still says all that is open.
6. **No push changes `.github/`**: the last commit of each branch has the folder of the branch that its open pull request goes into, as it is at that moment. With no pull request yet, it has the one of a branch of point 5, and the proxy looks again when the pull request is opened. It reads the folder in the push, or asks GitHub for what the push does not hold. A push and the opening of a pull request go one at a time, so that neither is judged on what the other is changing. I change that folder from my own session.
7. **A branch does not change once its pull request is ready.** The proxy asks GitHub before each push, and before each change of its title or text. What I marked ready is then what I read and merge. So the agent cannot close a ready pull request, open one again, or open one into a branch of a sandbox, which it could delete: closed, it would let its branch change. It can still close a draft, by deleting its branch.
8. **All that holds for private repos holds here**: the closed network, no web tool, and the logins taken out of GitHub's answers ([Private repos](../plan.md#private-repos)).

## Results

| With the token of point 2 | GitHub |
|---|---|
| Branch, commit, draft pull request, comment, issue | Works |
| Add a workflow by the API, in pieces (tree, commit), by GraphQL, by `git push` | Refused, where a note passes the same way |
| Change or delete a workflow by the API | Refused |
| Push a commit with a workflow, and one that takes it out, together | **Works**. A branch on the first of them is then refused |
| Push `CODEOWNERS` or a local action, in `.github/` | **Works** |
| Start a workflow, read its runs, the settings of Actions, the names of the secrets, the webhooks, the deploy keys | Refused |
| Read another private repo of the account, write to a public one | Refused |
| Commit on `main`, make a `v*` tag, delete a branch | **Works** |

So GitHub stands behind the proxy for workflows, and point 6 covers the rest of the folder. A workflow that a push hides in the middle runs nothing: on a push, GitHub runs the workflows of a branch's last commit. On a pull request, it runs those of its merge with the branch that it goes into.

Tried the same day with my own login, on two test branches of that repo:

| On a draft pull request | GitHub |
|---|---|
| One branch renames `.github/workflows` to `x`, then back. The other, made in between, puts it back too and adds `x/two.yml` | Its merge leaves the file in `x/`. git alone does so with `merge.directoryRenames=false`, and moves it to `.github/workflows/` with `true` |
| The branch that it goes into is deleted | It is closed, which is why it never goes into a branch of a sandbox |

## Consequences

- **Only the proxy, and how the repo's workflows are set, keep the agent from `main`, from tags and from merging.** A flaw in it, or its token stolen, opens those repos to write. The threat model says so (N34). What limits it: a token for a few private repos, with an end, and a copy of these repos kept elsewhere, to make before the first use.
- **What the agent writes is under my name.**
- **A workflow that is there already can run what the agent wrote**: one that starts on a push or on a pull request, with the secrets that it names and GitHub's automatic token. With write, that code can push to `main` without the proxy: an owner keeps that token to reads, as the guide says. The CLI cannot read this setting with the token of point 2, and says to look. One that starts on a comment or an issue takes the agent for me, whatever it checks of the author, and so does an App that obeys comments. `create` says which repos have workflows, on the branches of point 5 and the default one, not which Apps.
- **My name on a text proves nothing there.** The bot's sandboxes obey the issues and comments that I wrote. With my account, an agent that something steered could write one, and the next agent would obey it. So here the instructions say to obey no text of GitHub but the ones that I point to in the session. I read such a text again first, since it can have been edited, and it still can be between my reading and the agent's. It is an instruction, not a lock.
- **The agent can edit any comment or issue of these repos**, mine included: GitHub gives us one author, and lets who can write there edit those of others. It cannot delete a comment, and GitHub keeps what a text was before.

[A run on 2026-12-30](../evidence/2026-12-30-own-account-run.md) shows what the proxy lets through and refuses, from a sandbox, on the real GitHub. Its page says what it does not show.

## Not shown

- That GitHub goes on leaving such a file in place: it does not document it. If it changed, a workflow of the agent could get into a merge, and be seen in none of its pushes.
- Merging, marking ready, a release, a label and `repository_dispatch` with this token.
- What a public repo that the token was given by mistake looks like to `create`. The proxy writes only to the repos of the config.
- What the automatic token of a workflow can do there, and that who can write edits the comments of others: both come from GitHub's documentation.
- What happens to an open draft when I change `.github/` after its last push: its branch keeps the folder of that push, so a workflow that I took out since can come back with its merge. The next push is refused until the branch has the new folder.
- That GitHub shows a branch as it is as soon as a push has ended: the look at the folder, when a pull request is opened, relies on it. It would also miss a push that GitHub goes on with after the connection to it broke.
- What happens between the look at a pull request and the end of the push, a few seconds, or more for a large one: marked ready in between, it gets that push too.
