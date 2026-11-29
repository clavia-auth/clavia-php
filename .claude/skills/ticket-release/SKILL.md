---
name: ticket-release
description: Prepare a release of the Clavia PHP SDK — when a slice an application needs is merged, or when this repository's issues of a milestone are all closed — choose the version, write the changelog, open the release pull request, and after the maintainer's go, tag it so Packagist publishes it. Use when asked to release, publish, cut a version or close a milestone.
---

# Release the package

**`clavia-auth/clavia-php` has versions of its own** (clavia's `docs/design/sdks.md` §2, _Versions_):
semantic versions unrelated to Clavia's and to the other SDKs'. Each release states the oldest Clavia
release it is tested against (in `README.md`), and CI runs that one and `edge`. A milestone (`0.7 SDK`)
is a Clavia release: it groups the work that ships with it, and its name is not this package's version.

## 1. Is it time?

Release when either holds, and not for every merged pull request:

- **A slice an application or another repository needs is merged.** An open issue elsewhere that
  `Depends on clavia-auth/clavia-php#<n>`, with `#<n>` closed, is waiting for it:

  ```bash
  gh api -X GET search/issues -f q='org:clavia-auth is:issue is:open "Depends on clavia-auth/clavia-php"' \
    --jq '.items[] | "\(.repository_url | split("/") | last)#\(.number) \(.title)"'
  ```

- **This repository's issues of a milestone are all closed** (or moved to the next one, with the
  maintainer's agreement), so the Clavia release ships with an SDK tested against it. Unfinished
  work is moved, never released half-done.

  ```bash
  gh api "repos/clavia-auth/clavia-php/milestones?state=open" --jq '.[] | "\(.number) \(.title) open=\(.open_issues)"'
  ```

`main` must be green, every job of the CI matrix and the end-to-end workflow included.

## 2. Which version

Semantic Versioning; before 1.0, as its specification allows, a minor carries breaking changes:

- **Minor** (`0.2.0`): anything new, and any breaking change: a class or a method gone or renamed, an
  option changed or removed, an exception that changes kind, a PHP version dropped. Moving the oldest
  Clavia release tested against to a newer one is at least a minor.
- **Patch** (`0.1.1`): fixes only, nothing a caller must change.
- **1.0.0** is the maintainer's call. From then on a breaking change is a major version.

## 3. Prepare

- `CHANGELOG.md` in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) form: the
  `[Unreleased]` content becomes `## [X.Y.Z] - <date>`, opening with the Clavia release it is
  tested against, then Added, Changed, Fixed, Security, built from the merged pull requests since
  the last tag, written for the developers who install it, not as a commit list. A breaking change
  says what to do, under Changed. Update the compare links at the end.
- `composer.json` has no `version`: Packagist reads it from the tag, and the Release workflow
  refuses a tag when one is there.
- Branch `chore/release-X.Y.Z`, pull request `Release X.Y.Z` with `Part of` the issue it ships, as
  in **ticket-work**.

## 4. Publish, only after the release pull request is merged and the maintainer says go

Tagging publishes on Packagist, which reads the tag through its GitHub hook; a version installed
from there must never change, so a tag is never moved or deleted once pushed. It waits for an
explicit go. What the workflow does is in `CONTRIBUTING.md`, _Releasing_.

```bash
git fetch origin main && git tag -a vX.Y.Z -m "X.Y.Z" origin/main && git push origin vX.Y.Z
gh run watch "$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
curl -s https://repo.packagist.org/p2/clavia-auth/clavia-php.json | jq -r '.packages["clavia-auth/clavia-php"][].version' | head -3
```

The Release workflow verifies the tag (on `main`, every CI check green, no `version` in
`composer.json`, a `CHANGELOG.md` section) and creates the GitHub release with that section as its
notes. Never create the release by hand: the workflow does it, and a second one would make it fail.
If the workflow refuses the tag, Packagist may already list it: say so to the maintainer, who
decides whether to mark the version abandoned there, and release the fix as the next patch.

Then:

- Tell the dependents: the issues found in step 1 can move their requirement.
- Close the milestone in this repository only when its issues are all closed (it has the same
  name in every repository; each closes its own):

  ```bash
  gh api -X PATCH repos/clavia-auth/clavia-php/milestones/<number> -f state=closed
  ```

Report the Packagist and release links.
