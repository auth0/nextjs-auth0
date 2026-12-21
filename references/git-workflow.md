# Git Workflow

Sources: `CONTRIBUTING.md`, `.github/PULL_REQUEST_TEMPLATE.Md`, `.github/workflows/`, `git log`.

## Branches

- CI runs on pull requests and pushes to `main`, `v4`, and `beta`; target the branch the change belongs to.
- Release PRs come from `release/vX.Y.Z` branches (the `get-release-notes` action reads the PR body for that branch name). Releasing is not an agent task.
- Feature and fix branch names are not prescribed by the repo.

## Commit messages

Recent history uses Conventional Commits with an optional scope: `feat: ...`, `fix(skills): ...`, `chore(deps): bump ...`. There is no commitlint hook, so this is convention rather than enforcement.

## Pull requests

`.github/PULL_REQUEST_TEMPLATE.Md` (note the capital `M`) has these sections — keep them all:

1. Checklist (required; incomplete PRs are closed): all new/changed/fixed functionality is covered by tests (or N/A); documentation added for new/changed functionality (or N/A).
2. **Changes** — what is changing and why; types and methods added, deleted, deprecated, or changed; usage summary for new features or public API changes.
3. **References** — linked issues/PRs, community posts, related PRs in other repos.
4. **Testing** — how reviewers can verify, including manual steps and anything untested.

General contribution rules: [Auth0's contribution guidelines](https://github.com/auth0/open-source-template/blob/master/GENERAL-CONTRIBUTING.md) (linked from `CONTRIBUTING.md`).
