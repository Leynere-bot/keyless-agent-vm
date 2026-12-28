# Give a sandbox a private repo

For an owner of the repo. The bot reads it, and works from a fork of its own: it cannot push to the repo, merge, or change its settings. Why it is done this way is in [the plan](plan.md#private-repos), and what was tried in [the first run](evidence/2026-12-28-private-repo-run.md) and [the second](evidence/2026-12-28-role-raised-run.md).

**Before you start**, know what stays open:

- Claude's provider receives what the agent reads.
- A host that you list receives what is asked of it. One that fetches from elsewhere, such as a module proxy, passes it on to anybody.
- A workflow that you approve runs the agent's code with open internet, and can read the repo.

## Once for each repo

As an owner:

1. **The repo belongs to an organization**, a free one included. On a personal account, a collaborator can always write, so the CLI refuses it.
2. **Allow forks of private repos**: in the organization's settings, under Member privileges, then in the repo's settings, under Features.
3. **Set how workflows from forks run**: "Fork pull request workflows", under Actions, General, in the organization's settings first, since a repo cannot turn on what its organization has off, then in the repo's. The CLI cannot read these: `create` names the repo's page, for you to check.
   - "Send write tokens" and "Send secrets": **off**.
   - "Require approval for fork pull request workflows": **on**.
   - If you do not need CI on the agent's pull requests, turn "Run workflows from fork pull requests" off instead.
4. **Read the repo's own workflows**, since these settings are for `pull_request` alone:
   - One on `pull_request_target` or `workflow_run` must never run or build what a pull request holds. GitHub's documentation says that the first always runs, whatever the approval settings, and both can hold secrets and a token that writes.
   - One on a comment or a review looks at the author's permission, never at `author_association`, which says `COLLABORATOR` for the bot.
5. **Invite the bot with the Read role**, as an outside collaborator. It is not a member of the organization, and has no other private repo than those that the config lists.

Then, signed in to GitHub as the bot: accept the invitation, and fork the repo. The fork is private too.

## For each sandbox

1. **The config**, from the [example](../examples/dev.yaml), says that the repos are private, and lists every host that the sandbox reads:

   ```yaml
   network:
     mode: restricted
     read: [go.dev, dl.google.com, deb.debian.org]
   identities:
     github:
       account: bot
       private: true
       repos: []
       upstreams:
         - OWNER/REPO
   ```

   - List what the repo's build needs, and where its hosts redirect to: `go.dev` sends its downloads to `dl.google.com`.
   - List what the agent's own rules need. One that runs `gitleaks` before each commit must be able to install it: Debian's packages have it, but the stable version may be too old for the rule, as it was in the second run. `apt-get update` ends with an error about a host that is not listed, and still works for Debian's.
   - Claude is reached without being listed. So is GitHub, for the upstreams and the bot's forks of them: any other repo, a public one included, goes in `repos`.
2. **Run `create`.** It gives the link to make the token, signed in to GitHub as the bot, and says where to save it: a classic one, with the `repo` scope alone, and an end date that you choose. It refuses a token, a role or a config that opens more than this, and says what to change.

## While it runs

- **Leave the bot's role at Read.** If it is raised, the proxy refuses the next write, and all of GitHub until it is back. In the seconds that follow a pull request, that can be too late for its workflow, which GitHub may have started without your approval.
- **Before you approve a workflow, read the whole change**, the scripts that the workflow calls included. Whether a later push to the same pull request waits for an approval again was not tried: do not count on it.
- **Sync the fork by hand**, signed in as the bot, when a workflow changes on the repo's `main`: GitHub then refuses the bot's pushes until its fork has it. The agent stops and asks for it.
- **Merge by hand**, with the commit that you read: `gh pr merge --match-head-commit <commit>`. On GitHub Free, nothing else protects `main` of a private repo.

## At the end

`destroy` waits until you have revoked the token, signed in as the bot. To end the bot's access, remove it from the repo: GitHub then deletes its fork. What it pushed can stay readable from the repo by who knows a commit's hash.
