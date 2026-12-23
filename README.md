# TaskPred PR Risk Action (MIT)

Advisory 72-hour clean-merge probability & revert-risk check for pull requests. Uses `GITHUB_TOKEN` alone — zero TaskPred account, zero external secrets, zero signup.

## 5-Line Setup

```yaml
name: PR Risk Check
on: [pull_request]
permissions: { pull-requests: write, contents: read }
jobs:
  risk: { runs-on: ubuntu-latest, steps: [{ uses: nathandatatest/taskpred-pr-risk-action@v1 }] }
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `github-token` | `${{ github.token }}` | Token for reading PR history and upserting the advisory comment. |
| `max-history` | `25` | Trailing closed PRs used to estimate the repo Laplace-Beta base rate. |
| `post-comment` | `true` | Set to `false` to emit JSON summary to stdout without commenting. |

## What It Posts

One idempotent PR comment (marker `<!-- taskpred-pr-risk -->`) showing:

- Repository 72h clean-merge base rate (Laplace-Beta prior)
- Advisory 72h clean-merge probability (`5%`–`95%`) and risk tier (`Low` ≥ 70%, `Moderate` 45%–69%, `Elevated` < 45%)
- Triggered risk signals (changed files, diff size, sensitive paths, bot/agent author, draft, revert keyword)
- Deep link to the free zero-signup calibration audit: `https://taskpred.com/audit?repo=<owner/repo>`

The action is strictly advisory and exits `0` cleanly even if comment permissions are read-only (`403`).
