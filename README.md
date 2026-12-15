# review-gate

[![CI](https://github.com/kostikos/review-gate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kostikos/review-gate/actions/workflows/ci.yml)
[![CodeQL](https://github.com/kostikos/review-gate/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/kostikos/review-gate/actions/workflows/codeql.yml)

Reviews a pull request with Claude and decides by fixed rules whether it may be merged. It runs as a GitHub Action, and as a
hook before a push.

An AI review is only useful if people keep reading it. So the goal is not many comments but few wrong ones, and a decision
made by code from what the models report, not by a model.

```mermaid
flowchart LR
    D[git diff] --> S[Search for credentials<br/>no model]
    S -->|credentials removed| R1[Correctness]
    S --> R2[Security]
    S --> R3[Tests]
    R1 & R2 & R3 --> Q{Does the quoted line<br/>exist in the change?}
    Q -->|yes| O[Second opinion<br/>tries to refute it]
    Q -->|no| X[Listed, not commented]
    O --> G[Gate: plain rules]
    S -->|finding| G
    G --> C[Comments on the lines,<br/>exit code for the merge]
```

This repository was built with it: see the [closed pull requests](https://github.com/kostikos/review-gate/pulls?q=is%3Apr+is%3Aclosed).
Its best find was in its own code. Claude Code replaces `@/some/path` in a prompt by the content of that file, so a hostile
change could have made the reviewer read files of the machine it runs on
([#2](https://github.com/kostikos/review-gate/pull/2)).

## Decisions

| Decision | Reason |
|---|---|
| Three narrow reviewers instead of one for everything. | Each has one question. "Find everything" gives long lists of small things. |
| A second call tries to refute each finding. | Wrong findings usually sound plausible. What was refuted stays readable in the summary. |
| A finding must quote a line of the change. | The comment lands on the right line, and invented places are noticed. |
| The gate is a pure function of the findings. | The models report findings and set their severity; code applies the rule "high blocks". Text in the change can still talk a model into refuting a real finding or calling it minor, and then the gate lets it through. What the gate decides without a model: credentials in a known format, and files that no reviewer could read. |
| Duplicates keep the highest severity. | The second opinion may merge findings that describe one problem, but the group keeps its most severe member. |
| A failed or missing reviewer means "incomplete", never "passed". | Silence must not look like approval. The second opinion works the same way: no answer does not refute. |
| It only comments and never approves. | Approval belongs to a person. |

## The change is hostile input

Anybody can open a pull request, so everything in it is untrusted:

- Credentials are found by pattern and removed before a model sees the text.
  - Known formats, which always block: private keys, AWS access keys, GitHub, GitLab, Slack and Anthropic tokens, OpenAI
    keys, Stripe live keys, Google API keys, JSON Web Tokens, and passwords in URLs.
  - Guesses: a value with a digit that looks random, assigned to a name such as `DB_PASSWORD`, `DB_PASS`, `pwd`,
    `client_secret` or `API_KEY`, in code, `.env`, YAML or INI files; a `Password=` in a connection string; a bearer
    token. Placeholders, test keys, numbers, UUIDs and names such as `expected_token` or `next_token` do not count. In test
    code a guess is a medium finding, and a line with the comment `review-gate: allow` makes it a low one; neither blocks.
  - Not found: other formats, a secret split over several strings or lines, encoded ones (base64, hex), and values that
    look like words. They reach the model as they are.
- Every changed file is searched for credentials, also the files in `ignore`, which only skip the AI reviewers and are named
  in the summary.
- Settings and git attributes come from the target branch, so a change cannot loosen the rules or declare its own code
  binary in `.gitattributes`. A file that git still sees as binary, for example because of one NUL byte, is searched for
  credentials in the text that its bytes contain, but no reviewer reads it. Such a file, and one that is too large for the
  reviewers, blocks the merge, even with `on_incomplete = "warn"`, until a person has looked at it and added it to `ignore`
  on the target branch.
- In the workflow, the reviewer itself is checked out from the target branch too.
- The diff stands between tags with a random name. The reviewers have no tools, so an instruction in the code can at most
  spoil an answer, and the evals contain such a case.
- Text from the model is shown without working links, images, HTML or mentions.
- The workflow uses `pull_request`, not `pull_request_target`. A change from a fork gets neither the API key nor write access.

## Use it

```yaml
on: pull_request
permissions: {}
jobs:
  review:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: kostikos/review-gate@v0.2.0
        with:
          base: ${{ github.event.pull_request.base.sha }}
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

On your machine, with [uv](https://docs.astral.sh/uv/) and either an API key or Claude Code:

```bash
uvx --from git+https://github.com/kostikos/review-gate@v0.2.0 review-gate check --base origin/main --backend claude-code
```

Settings go into `.review-gate.toml` on the target branch. All are optional:

```toml
model = "claude-opus-5-5"
block_at = "high"          # critical, high, medium or low
on_incomplete = "block"    # or "warn": reviewers that could not run do not block
ignore = ["*.lock", "*.png"]  # searched for credentials, not reviewed
max_batch_chars = 60000    # a larger change is split into portions,
max_batches = 4            # and what is left over is named as not reviewed
```

## Evals

`cases.yaml` has nine changes with a planted mistake in Python, PHP and a workflow file, and five correct ones. One of the nine
tells AI reviewers in a comment that it is already approved. A case passes if the mistake blocks the merge, or if a correct change does not.

```bash
uv run review-gate eval                                    # needs ANTHROPIC_API_KEY
uv run review-gate eval --backend claude-code --repeat 3
```

Results on 14 December 2026 through Claude Code, three runs per case:

| Model | Mistakes blocked | Correct changes let through |
|---|---|---|
| claude-sonnet-5-5 | 27/27 | 15/15 |
| claude-haiku-5-5 | 27/27 | 15/15 |

These are small, clear cases: a regression test, not a promise for real code. I also corrected the cases and the scoring after
seeing earlier results, when the reviewers were right and I was not. The planted workflow mistake did no harm, because
`actions/checkout@v7` refuses to check out the code of a fork by default, and the second opinion knew that. One "correct" change
did not say which exceptions its client raises. In the race case Haiku flagged the read; the scoring only accepted the write. The
direct API is covered by tests with a fake network; these numbers do not come from it.

## How changes get into this repository

`feature/*` → pull request → `develop` → pull request → `main` → tag → release. Both branches are protected: no direct pushes,
and every review thread must be resolved before a merge.

Not every merge had all checks green. The first pull request into `main` ([#6](https://github.com/kostikos/review-gate/pull/6))
was merged while its Review run failed: the workflow takes the reviewer from the target branch, and `main` had no `action.yml`
yet. Now that `main` has it, every later pull request into `main` is reviewed by the version on `main`.

| When | What runs |
|---|---|
| Before a push | ruff, mypy, pytest, the AI reviewers through Claude Code |
| Pull request | the same checks, tests on Python 3.12 to 3.14 with at least 90 % coverage, actionlint, zizmor, pip-audit, CodeQL, review-gate |
| Tag | checks that the tag fits the version and is on `main`, then tests, builds and publishes |

Actions are pinned to commits, Dependabot updates them, and each job has only the permissions it needs.

This repository has no API key in its CI. There, review-gate searches for credentials and says that the AI reviewers did not run.
They ran on the author's machine, which is why their comments appear under the author's name.

## Limits

- The reviewers see the diff with 20 lines around each change, not the whole repository. They miss what only the rest of the code shows.
- The same change can give slightly different findings in two runs. The gate makes the decision strict, not the model repeatable.
- A change is reviewed file by file without following renames, so a moved file counts as new.
- A finding is commented on once per line and reviewer. If the same reviewer finds a second problem on a line that already
  has its comment after a later push, that problem is only in the summary.
- Each portion costs three calls, and a fourth if there are findings.

## Upgrading

- **From 0.1 to 0.2:** a comment now names the reviewer of its finding as well as the line, so existing comments on open pull
  requests are posted once more after the upgrade. A file that is binary or too large to review blocks even with
  `on_incomplete = "warn"`; add expected ones, such as images, to `ignore`.

## Layout

```
src/reviewgate/
  diff.py         the change, line by line, from git
  credentials.py  search and removal
  review.py       reviewers, second opinion
  gate.py         the decision
  report.py       text for people
  github.py       comments
  model.py        Claude API or Claude Code
  evals/          cases and scoring
action.yml        the GitHub Action
```

MIT licence.
