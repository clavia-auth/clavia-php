# Contributing

Thank you for helping. This guide says how work is planned, how to propose a change, and what
a change must meet to be merged.

## How work is planned

Everything is tracked on the [Clavia project board](https://github.com/orgs/clavia-auth/projects/1),
shared by every Clavia repository: the server ([clavia](https://github.com/clavia-auth/clavia)), its
[dashboard](https://github.com/clavia-auth/clavia-dashboard) and the SDKs
([core](https://github.com/clavia-auth/clavia-js-core), [Next.js](https://github.com/clavia-auth/clavia-js-next),
[Effect](https://github.com/clavia-auth/clavia-js-effect), and this one, PHP).

- **Issues** describe one need each. The issue type says what kind (Feature, Bug, Task,
  Security), `area: …` labels say where, and the board adds priority (P0–P3) and size (XS–XL).
- **Milestones** are Clavia's versions (`0.1 First release`, `0.2 Passkeys`, …), with the same
  names in every repository, so a release can span them. The SDK packages have version numbers of
  their own (semantic versions, stated against the Clavia releases they are tested with): a
  milestone groups the SDK work that ships with that Clavia release.
- **Large features** get a design first, in `docs/design/` of the clavia repository, and an
  issue labelled `needs-design`. Once the design is agreed, it is cut into issues small enough
  for one pull request each.
- Statuses move **Backlog → Ready → In progress → In review → Done**. An issue is Ready when
  its "Done when" is clear.
- **Ready holds up to five issues**, refilled from Backlog by the Board workflow in priority
  order (milestone, priority, type, size), never with an issue that `needs-design` or depends
  on an open one. **At most two are In progress** at a time; In review is the maintainer's
  queue and does not count. The board shows both limits.

## Proposing a change

1. Find or open the issue. For anything beyond a small fix, say in it how you intend to solve it
   before writing much code.
2. Branch from `main`: `feature/<issue>-<slug>`, `fix/<issue>-<slug>`.
3. Open a pull request that says `Fixes #<issue>`, and fill in the checklist.
4. `main` is protected: a pull request, green checks, no force-push.

## Setting up

PHP 8.4 or later and Composer 2, then `composer install`.

| Command                    | What it does                                                        |
| -------------------------- | ------------------------------------------------------------------- |
| `composer check`           | the coding standard, static analysis and the tests: what CI runs    |
| `composer cs-check`        | PHPCS: PSR-12, lines of at most 120 characters                      |
| `composer cs-fix`          | PHPCBF: fixes what PHPCS can                                        |
| `composer static-analysis` | Psalm, level 1, no baseline                                         |
| `composer test`            | PHPUnit                                                             |

CI runs `composer check` on PHP 8.4 and 8.5 with the highest versions of the dependencies `composer.json`
allows, and the tests with the lowest (the tools' own lowest versions are not the package's concern). To try the
lowest locally:

```bash
composer update --prefer-lowest --prefer-stable && composer test
composer update   # back to the highest
```

## What a change must meet

- `composer check` is green.
- The behaviour is covered by tests, refusals included.
- Standards only: the SDK configures itself from the issuer and depends on nothing specific to
  Clavia. The public surface follows the design; a change to it changes the design first.
- Tokens and secrets are never logged.
- Every PHP file starts with the header of `.docheader` (`LicenseHeaderTest`).
- Read `CLAUDE.md` before a change: it holds the rules.

## Working with Claude

Claude does most of the implementation, and merges its own pull requests, squashed, once every
required check is green, unless the maintainer asked to review first; the maintainer reviews when
they choose, and can stop or revert any change. Claude never approves, pushes to `main` or
bypasses a ruleset (`--admin`); a design's pull request is the maintainer's to merge, and a
release tag waits for their go. The steps are skills in `.claude/skills/`, which Claude Code
loads in this repository:

| Skill            | Use it to                                                | Ask for example                |
| ---------------- | -------------------------------------------------------- | ------------------------------ |
| `ticket-pick`    | choose the next issue                                    | "What should we work on next?" |
| `ticket-work`    | take an issue to a pull request awaiting review          | "Work on #12"                  |
| `ticket-review`  | answer a review and push the fixes                       | "Address the review on #30"    |
| `ticket-triage`  | classify issues; cut large work into sub-issues          | "Triage the new issues"        |
| `ticket-design`  | write the design a `needs-design` issue requires         | "Design #10"                   |
| `ticket-release` | prepare and, on the maintainer's go, publish a release   | "Release 0.1.0"                |

Claude picks the skill from the request; `/ticket-work 12` names one explicitly.

- **In Claude Code** (your machine, or a Claude session with the repositories attached), the
  skills work fully. `.claude/scripts/board.sh` sets Status, Priority and Size on the board
  when `gh` has the `project` scope (`gh auth refresh -s project`).
- **On GitHub**, anyone with write access can mention `@claude` in an issue, a pull request or a
  review ("@claude work on this issue"). That run cannot change board fields, so the board's own
  automations move the card when the pull request is opened and merged. It runs `composer install`
  and `composer check` there, and relies on the CI checks of its pull request for the full matrix.
- A pull request opened through the maintainer's own login is already theirs: GitHub cannot
  request their review on it. Pull requests opened from `@claude` come from Claude's app and do
  request it.

Claude's pull requests are reviewed like anyone else's.

## Releasing

Releases are tags, `vX.Y.Z` (Semantic Versioning), each with its section in `CHANGELOG.md`; the
**ticket-release** skill prepares them. Packagist reads the tags from GitHub through its hook, so a pushed tag
is published: `composer.json` states no `version`. The Release workflow (`.github/workflows/release.yml`) checks
that the tag is on `main`, that every CI check passed on its commit, that `composer.json` states no version and
that the changelog has its section, then creates the GitHub release with that section as its notes.

Once, before the first release, the maintainer registers the repository on Packagist under the `clavia-auth`
vendor and lets Packagist install its GitHub hook.

## Security

Never report a vulnerability in a public issue: see [SECURITY.md](SECURITY.md).

## Licence

By contributing, you agree that your contribution is licensed under the BSD 3-Clause licence
of this repository.
