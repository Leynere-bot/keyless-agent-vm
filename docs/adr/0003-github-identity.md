# ADR 0003: the bot's GitHub token, and working from a fork

- **Status**: accepted on 2026-12-26
- **Decides**: [F3](../plan.md#f3-decision-github-identity), the token of each sandbox and fork mode (D10, D15)
- **Added on 2026-12-27**: [private repos](#private-repos), D16
- **Tested**: on 2026-12-26, from a Docker Sandboxes VM, on a public scratch repo where the bot has no role, working from its fork, the token held by a test proxy that refused no call to GitHub: the refusals below are GitHub's own

## Context

A sandbox needs one identity that writes: it pushes branches and opens pull requests. The agent is root in its VM and may obey a text it read, so the token has to be weak by itself, and stay out of the VM.

## Decision

1. **A classic token with the `public_repo` scope alone**, never `workflow`: one per sandbox, named after it, with an expiry. It reaches no private repo.
2. **I make it by hand**, signed in as the bot in my own session, since no API creates personal tokens. I hand it over as a one-time file, and revoke it by hand at `destroy`, which waits until GitHub answers 401.
3. **The proxy holds it.** It removes every login that the VM sends to GitHub, and adds the token on `api.github.com` and on git's own paths of `github.com` only.
4. **I sync the fork by hand**, signed in as the bot in my own session, each time a workflow changes on the upstream's `main`.

## Options

| | Works for a pull request from the fork | Why |
|---|---|---|
| **Classic, `public_repo`** | Yes | Chosen: everything needed passes, and no private repo is in reach |
| Classic, `repo` | Yes, on a private repo ([below](#private-repos)) | It adds the private repos, for nothing that a public one needs |
| Fine-grained, on the fork | **No** | GitHub refuses to open a pull request on a repo where the bot has no role (REST: 403; GraphQL: "not accessible") |
| `gh auth login` by device code | Not tried | It asks for wider scopes, and the classic token was enough |

## Results

With `public_repo`:

| Tried as the bot | Result |
|---|---|
| Push a branch to the fork, with `git` | Works, also with a full pack (`--no-thin`), which the proxy needs in order to read it |
| Open a pull request on the upstream with `gh`, comment on it | Works; "Allow edits by maintainers" is on by default |
| `gh pr list`, `gh pr diff` | Work |
| `gh pr view` | Fails: its default fields need the `read:org` scope. Reading it with `gh api` works; `gh pr view --json` with chosen fields should, and was not tried |
| Push a branch or a tag to the upstream, move its `main`, write a file | Refused |
| Merge a pull request, its own or mine; label one; edit mine; edit or delete my comment | Refused |
| Start a workflow, approve its own run, post a status, make a release, change a setting, list the secrets | Refused |
| Push a changed workflow to its fork, or write one through the API | Refused; for the push, GitHub says that the `workflow` scope is missing |
| Sync the fork (`merge-upstream`) once a workflow changed upstream | Refused (422) for want of that scope, and so is pushing a branch based on the new `main` |
| Once revoked | 401 |

On the upstream's side:

- **The workflows of the bot's pull request wait for my approval.**
- **Its approval of my pull request is accepted and does not count**: the review is still required, and the merge still blocked.
- **Its comment starts the `issue_comment` workflow**, which reads the commenter's permission, finds no more than `read`, and skips its privileged step.

The token was not found in the VM, searched as root: the environment of every process, the home folders, `/etc`, `/run` and the temporary folders. GitHub gives its expiry with each answer, in the `github-authentication-token-expiration` header.

**Not shown**: a push after a sync by hand, which M4 tries; and whether a fine-grained token can push to the fork, since the one push tried carried a changed workflow.

## Private repos

For a sandbox with private upstreams (D16), the token has the `repo` scope alone. The rest of the decision stays: a classic token made and revoked by hand, held by the proxy, and a fork made and synced by hand.

Tried on 2026-12-27, on a private scratch repo of an organization on GitHub Free, by a program that held the token and refused nothing itself. The bot was an outside collaborator with the Read role, working from its private fork. The owner had set what [the plan](../plan.md#private-repos) asks for: forks allowed, workflows from forks run only once approved, with no write token and no secret.

| Tried as the bot | Result |
|---|---|
| Clone the upstream, push a branch to the fork, open a pull request with `gh`, comment on it | Works; "Allow edits by maintainers" is on, and no edit was tried |
| `gh pr view --json` with chosen fields, `gh pr list`, `gh pr diff`, `gh issue list` | Work |
| Push a branch or a tag to the upstream, push to its `main`, write a file | Refused; the same push to a branch passed while the role was Write |
| Merge a pull request, its own or mine; label one; edit mine; edit my comment | Refused |
| Start a workflow, approve its own run, post a status, make a release, change a setting, make the repo public, list the secrets, add a deploy key or a webhook, make itself admin | Refused |
| Make its private fork public | Refused (422), and the fork stayed private |
| List the private repos it reaches, by REST and by GraphQL | The upstream and the fork; the bot had no other |
| Read whether the upstream allows forks, and its own role (the repo's `permissions`) | Works; its role as a collaborator (`/collaborators/<bot>/permission`) is refused (404) |
| Read the settings of Actions on the upstream: the approval, the write token and the secrets of workflows from forks | **Refused** (404), and on the organization (403) |
| Once revoked | 401 |

- **With these settings, the workflow of its pull request waited for my approval.** Once approved, it got no secret, and its token, which asked for write, could not write. From a branch of the upstream itself, the same workflow got both.
- **A change of role is seen with the same token**: Write, then Read again, each showed in the repo's `permissions`, read every 5 seconds.
- **A membership is seen**: once the bot was a member of the organization, `/orgs/<org>/members/<bot>` answered 204 instead of 404, and `/user/orgs` listed the organization, without the `read:org` or `user` scope that GitHub's documentation asks for there.
- **GitHub calls the bot `COLLABORATOR`** in `author_association`, with the Read role alone, and `MEMBER` once it is one. So an upstream's workflow that trusts this word trusts the bot: it must check the permission.
- **The fork goes with the access**: GitHub deleted it seconds after the bot was removed from the upstream.
- **What was pushed stays**: with the pull request closed and the branch deleted, the commit could still be read from the upstream.
- **Its approval of my pull request is accepted.** Nothing there requires a review, since GitHub Free has no rules on private repos: what protects `main` is the Read role, and that workflows from forks get no write token.
- **A `public_repo` token of the same bot sees none of it**: no private repo by REST or GraphQL, and the upstream is refused by name and to `git`.

So D16 stands. One thing changes: **the CLI cannot check how workflows from forks are set.** With a write token, one that the bot wrote could push to `main`; without the approval, it runs with open internet. So `create` asks the owner to check the three settings, and names the page.

**Not shown**: a changed workflow pushed to the private fork, and its sync once one changed upstream; a maintainer's push to it; who else can read it; whether a second push waits for an approval again; the bot's comment and an `issue_comment` workflow; an organization that restricts classic tokens, or a paid plan. The work from a sandbox, through this project's proxy, was [shown the day after](../evidence/2026-12-28-private-repo-run.md).

## Consequences

- **GitHub limits what the bot does to the upstream; the proxy limits the rest.** `public_repo` is not tied to a repo: by GitHub's own description of the scope, which the trial did not try, it also covers new public repos, comments on any public repo and the settings of the bot's fork. The proxy's list of writes is the only control there. `repo` opens the same, and the private repos the bot can reach.
- **`github.repos` is enforced by the proxy alone**, for the same reason.
- **The agents' instructions say how to read a pull request without `read:org`**, a scope the token does not get.
- **The bot can be behind**: between a workflow's change on `main` and my sync, it cannot push a branch based on it. Its instructions say to stop and ask me.
- **`start` warns about a week before the token expires**, and a new one is handed over the same way.
- **A collaborator role, or a GitHub App, would be a new decision**, with collaborator mode ([Later](../plan.md#later)).
