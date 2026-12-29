# Give a sandbox a private repo of your own account

For a private repo that belongs to your personal account. The agent writes with **your own account**, on branches of its own in the repo. Why, and what was tried: [ADR 0004](adr/0004-own-account.md).

**Prefer [the bot](private-repos.md) when the repo can belong to an organization**, a free one included: GitHub itself then keeps the agent from writing to it. Here, on GitHub Free, only the proxy does, and how the repo's workflows are set.

**Before you start**, know what stays open:

- **If the proxy fails, nothing else protects `main`.** A workflow can also get around it (below). Keep a copy of the repo elsewhere, one that a forced push does not follow.
- What the agent writes on GitHub is under your name. It can also edit any comment or issue of the repo, yours included. **So your name on a text does not say that you wrote it.**
- A workflow that starts on a push or on a pull request runs what the agent wrote, with open internet, the secrets that it names and a token that GitHub gives it. **If that token can write, the agent's code can push to `main` without the proxy.** One that starts on a comment or an issue takes the agent for you, and so does an App that obeys comments. Read each one first: `create` names the repos that have workflows.
- Claude's provider receives what the agent reads, and a host that you list receives what is asked of it.

## Set it up

1. **Keep the workflows' token to reads**: on the repo's page, Settings, Actions, General, under "Workflow permissions", choose "Read repository contents and packages permissions", and leave "Allow GitHub Actions to create and approve pull requests" off. Then look for `permissions:` in each workflow that starts on a push or on a pull request: none gives a write. The CLI cannot read these.
2. **The config**, from the [example](../examples/dev.yaml):

   ```yaml
   network:
     mode: restricted
     read: [go.dev, dl.google.com, deb.debian.org]
   identities:
     github:
       account: own
       private: true
       repos: []
       upstreams:
         - YOUR-ACCOUNT/REPO
   ```

   `read` is explained in [the guide for the bot](private-repos.md#for-each-sandbox).

   The agent's pull requests go into the default branch of each repo. To choose others, list them under `github`, repo by repo: the list replaces the default, so name `main` in it if you want it. `create` shows them.

   ```yaml
       bases:
         YOUR-ACCOUNT/REPO: [main, dev]
   ```
3. **Run `create`.** It gives the link to make the token, signed in to GitHub as yourself. The page is filled in, but for the repos:
   - Under "Repository access", choose "Only select repositories", and those of the config alone. **Add no public repo**: `create` cannot see it.
   - Leave the rights as they are: Contents, Issues and Pull requests. Above all, add neither Workflows nor Administration.
   - Save the token where `create` says.

   It refuses a token that sees another private repo, or that has the right Workflows, Actions, Secrets, Webhooks or Administration. It does not look for the others.

## While it runs

- **Say which issue to work on**, in the session, and read it again just before, in its source (Edit): the page does not show the comments hidden in a text, and the agent gets them. GitHub shows "edited" on a text that was changed, with its history. That covers the issue's own text, and a review with its comments on the lines: for a comment under them, say so too. The description of a pull request never counts, since an agent often wrote it. The agent is told to obey no other text of GitHub, under your name or not. If a repo's `AGENTS.md`, or your own shared rules, say that what you wrote is an instruction, take that out: the agent is told that they do not win, but two rules that disagree are a risk.
- **You mark a pull request ready, and you merge it**, on GitHub. The agent only opens drafts.
- **Once it is ready, its branch, its title and its text do not change any more.** If you mark it ready during a push, read it again. For one more change, turn it back into a draft.
- **You change `.github/` yourself**, from your own session. When you did, the agent merges the branch that its pull request goes into before it can push again. If you took a workflow out, have it do so, or close the pull request: until its next push, its branch still has the old folder.
- **If you change where a pull request goes**, to a branch that is not one of those of the config, the agent can no longer push to it.
- **Merge with the commit that you read**: `gh pr merge --match-head-commit <commit>`.

## At the end

`destroy` waits until you have revoked the token, signed in as yourself. The branches of the sandbox stay in the repo. For a sandbox in doubt, `rebuild --purge` deletes them, and closes their pull requests, in the repos that the config names: look yourself at one that you took out of it.
