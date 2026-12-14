# Contributing

```bash
uv sync
git config core.hooksPath .githooks   # run the checks before every push
```

1. Branch from `develop`: `feature/...` or `fix/...`.
2. Write a test that fails without your change.
3. Push. The hook runs ruff, mypy, pytest and, if Claude Code is installed, the AI reviewers.
4. Open a pull request against `develop`. Fix every finding, or answer why not, and resolve the thread.

`REVIEW=0 git push` skips the AI reviewers for one push.

## Comments on a pull request from your machine

Use a released version, not `uv run`: that would start the program of the branch under review with your token.

```bash
GITHUB_TOKEN=$(gh auth token) uvx --from git+https://github.com/kostikos/review-gate@v0.1.0 \
    review-gate check --base origin/develop --head origin/feature/some-change --backend claude-code \
    --pull-request 12 --repository kostikos/review-gate
```

## Release

1. Set the version in `pyproject.toml` and run `uv lock`, in a pull request to `develop`.
2. Open a pull request from `develop` to `main` and merge it.
3. Tag the merge commit: `git tag -a v0.2.0 -m v0.2.0 && git push origin v0.2.0`. The workflow does the rest.
