"""Zero-dependency advisory PR revert-risk scorer for GitHub Actions."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


COMMENT_MARKER = "<!-- taskpred-pr-risk -->"
DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_AUDIT_URL = "https://taskpred.com/audit"
SENSITIVE_PATH_RE = re.compile(
    r"(?:auth|billing|payment|migration|security|deploy|crypto|secret|permission|schema)",
    re.IGNORECASE,
)
REVERT_NUM_RE = re.compile(r"(?:revert(?:s|ed)?[^0-9#]{0,40}#(\d+))", re.IGNORECASE)
REVERT_KEYWORD_RE = re.compile(r"\brevert\b", re.IGNORECASE)
BOT_TOKENS = (
    "dependabot",
    "renovate",
    "github-actions",
    "codecov",
    "snyk",
    "copilot",
    "codex",
    "claude",
    "devin",
    "sweep",
    "cursor",
)


def _clamp_prob(value: float) -> float:
    return round(max(0.05, min(0.95, float(value))), 4)


def _is_bot_or_agent(pr: dict[str, Any]) -> bool:
    user = pr.get("user") if isinstance(pr.get("user"), dict) else {}
    if str(user.get("type") or "").strip().lower() == "bot":
        return True
    login = str(user.get("login") or "").strip().lower()
    if login.endswith("[bot]") or login.endswith("-bot"):
        return True
    return any(tok in login for tok in BOT_TOKENS)


def _github_request(
    method: str,
    url: str,
    token: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "taskpred-pr-risk-action/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(getattr(resp, "status", 200)), json.loads(raw) if raw.strip() else None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body: Any = json.loads(raw)
        except json.JSONDecodeError:
            body = {"message": raw or str(exc)}
        return int(exc.code), body
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, {"message": str(exc)}


def compute_base_rate(closed_prs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute Laplace-Beta(1,1) clean-merge base rate from trailing closed PRs."""
    prs = [p for p in closed_prs if isinstance(p, dict)]
    reverted_numbers: set[int] = set()
    for pr in prs:
        text = f"{pr.get('title') or ''}\n{(pr.get('body') or '')[:500]}"
        for match in REVERT_NUM_RE.finditer(text):
            try:
                reverted_numbers.add(int(match.group(1)))
            except ValueError:
                pass

    total = len(prs)
    merged = 0
    clean = 0
    reverted = 0
    for pr in prs:
        if not pr.get("merged_at"):
            continue
        merged += 1
        number = int(pr.get("number") or 0)
        if number in reverted_numbers:
            reverted += 1
        else:
            clean += 1

    base_rate = _clamp_prob((clean + 1) / (total + 2))
    raw_clean_rate = round(clean / total, 4) if total > 0 else None
    return {
        "prs_analyzed": total,
        "merged_count": merged,
        "clean_count": clean,
        "reverted_count": reverted,
        "raw_clean_rate": raw_clean_rate,
        "base_rate": base_rate,
    }


def score_pr_risk(
    pr: dict[str, Any],
    base_rate_info: dict[str, Any],
    files: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute an advisory 72h clean-merge probability and risk tier for a PR."""
    prob = float(base_rate_info.get("base_rate", 0.5))
    signals: list[str] = []

    changed_files = pr.get("changed_files")
    if changed_files is None and files is not None:
        changed_files = len(files)
    changed_files = int(changed_files or 0)

    additions = int(pr.get("additions") or 0)
    deletions = int(pr.get("deletions") or 0)
    total_lines = additions + deletions
    if total_lines == 0 and files:
        total_lines = sum(
            int(f.get("additions") or 0) + int(f.get("deletions") or 0)
            for f in files
            if isinstance(f, dict)
        )

    if changed_files >= 20:
        prob -= 0.14
        signals.append(f"Large file spread ({changed_files} files changed)")
    elif changed_files >= 10:
        prob -= 0.08
        signals.append(f"Moderate file spread ({changed_files} files changed)")

    if total_lines >= 800:
        prob -= 0.14
        signals.append(f"Very large diff ({total_lines} lines changed)")
    elif total_lines >= 300:
        prob -= 0.07
        signals.append(f"Substantial diff ({total_lines} lines changed)")

    sensitive_hits: list[str] = []
    for f in files or []:
        if not isinstance(f, dict):
            continue
        filename = str(f.get("filename") or "")
        if filename and SENSITIVE_PATH_RE.search(filename):
            sensitive_hits.append(filename)
    if sensitive_hits:
        penalty = min(0.18, 0.09 + 0.03 * (len(sensitive_hits) - 1))
        prob -= penalty
        preview = ", ".join(sensitive_hits[:3])
        extra = f" (+{len(sensitive_hits) - 3} more)" if len(sensitive_hits) > 3 else ""
        signals.append(f"Sensitive paths touched: `{preview}`{extra}")

    if _is_bot_or_agent(pr):
        prob -= 0.06
        signals.append("Bot/agent-authored PR")

    if bool(pr.get("draft")):
        prob -= 0.08
        signals.append("Draft PR (still in progress)")

    title = str(pr.get("title") or "")
    if REVERT_KEYWORD_RE.search(title):
        prob -= 0.10
        signals.append("Revert keyword in PR title")

    if not signals:
        signals.append("Small, low-surface-area change (no elevated risk signals)")

    final_prob = _clamp_prob(prob)
    if final_prob >= 0.70:
        tier = "Low"
    elif final_prob >= 0.45:
        tier = "Moderate"
    else:
        tier = "Elevated"

    return {
        "probability": final_prob,
        "risk_tier": tier,
        "signals": signals,
        "changed_files": changed_files,
        "total_lines": total_lines,
        "sensitive_files_count": len(sensitive_hits),
    }


def _resolve_audit_url(raw: str | None) -> str:
    candidate = str(raw or "").strip()
    if candidate.startswith(("https://", "http://")):
        return candidate
    return DEFAULT_AUDIT_URL


def format_comment_body(
    repo: str,
    score: dict[str, Any],
    base_rate_info: dict[str, Any],
    audit_url: str = DEFAULT_AUDIT_URL,
) -> str:
    """Render the idempotent Markdown advisory comment body."""
    prob_pct = f"{float(score['probability']) * 100:.0f}%"
    base_pct = f"{float(base_rate_info['base_rate']) * 100:.0f}%"
    resolved_base = _resolve_audit_url(audit_url)
    sep = "&" if "?" in resolved_base else "?"
    full_audit_url = f"{resolved_base}{sep}repo={urllib.parse.quote(repo, safe='/')}"
    signal_lines = "\n".join(f"- {sig}" for sig in score.get("signals", []))
    return (
        f"{COMMENT_MARKER}\n"
        f"### TaskPred Advisory PR Risk: **{score['risk_tier']}** (`{prob_pct}` 72h clean-merge prob)\n\n"
        f"| Metric | Value |\n"
        f"| --- | --- |\n"
        f"| Advisory 72h clean-merge probability | **{prob_pct}** |\n"
        f"| Risk tier | **{score['risk_tier']}** |\n"
        f"| Repo base rate (Laplace-Beta, n={base_rate_info['prs_analyzed']}) | {base_pct} |\n"
        f"| Diff size | {score['changed_files']} file(s), {score['total_lines']} line(s) |\n\n"
        f"**Signals**\n{signal_lines}\n\n"
        f"_[Run the full 25-PR calibration audit]({full_audit_url}) — free, zero signup._"
    )


def upsert_pr_comment(
    repo: str,
    pr_number: int,
    body: str,
    token: str,
    *,
    api_base: str = DEFAULT_API_BASE,
) -> dict[str, Any]:
    """Create or update a single idempotent PR comment identified by COMMENT_MARKER."""
    if not token:
        return {"posted": False, "reason": "missing_token"}
    comments_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
    status, existing = _github_request("GET", comments_url, token)
    if status == 403:
        return {"posted": False, "reason": "forbidden", "status": 403}
    existing_id: int | None = None
    if 200 <= status < 300 and isinstance(existing, list):
        for item in existing:
            if isinstance(item, dict) and COMMENT_MARKER in str(item.get("body") or ""):
                cid = item.get("id")
                if isinstance(cid, int):
                    existing_id = cid
                    break

    if existing_id is not None:
        update_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/comments/{existing_id}"
        u_status, _u_body = _github_request("PATCH", update_url, token, payload={"body": body})
        if 200 <= u_status < 300:
            return {"posted": True, "action": "updated", "comment_id": existing_id}
        if u_status == 403:
            return {"posted": False, "reason": "forbidden", "status": 403}
        return {"posted": False, "reason": "update_failed", "status": u_status}

    create_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/{pr_number}/comments"
    c_status, c_body = _github_request("POST", create_url, token, payload={"body": body})
    if 200 <= c_status < 300:
        cid = c_body.get("id") if isinstance(c_body, dict) else None
        return {"posted": True, "action": "created", "comment_id": cid}
    if c_status == 403:
        return {"posted": False, "reason": "forbidden", "status": 403}
    return {"posted": False, "reason": "create_failed", "status": c_status}


def main(argv: list[str] | None = None) -> int:
    del argv
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    event_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
    post_comment = os.environ.get("INPUT_POST_COMMENT", "true").strip().lower() not in {"0", "false", "no", "off"}
    audit_url = _resolve_audit_url(os.environ.get("INPUT_AUDIT_URL"))
    try:
        max_history = max(1, min(100, int(os.environ.get("INPUT_MAX_HISTORY", "25").strip() or "25")))
    except ValueError:
        max_history = 25

    pr: dict[str, Any] = {}
    if event_path and os.path.isfile(event_path):
        try:
            with open(event_path, "r", encoding="utf-8") as fh:
                event = json.load(fh)
            if isinstance(event, dict) and isinstance(event.get("pull_request"), dict):
                pr = event["pull_request"]
        except (OSError, json.JSONDecodeError):
            pr = {}

    if not repo or not pr:
        print(json.dumps({"ok": True, "skipped": True, "reason": "missing_repository_or_pull_request"}))
        return 0

    pr_number = int(pr.get("number") or 0)
    pulls_url = (
        f"{DEFAULT_API_BASE}/repos/{repo}/pulls"
        f"?state=closed&per_page={max_history}&sort=updated&direction=desc"
    )
    p_status, closed_prs = _github_request("GET", pulls_url, token)
    base_rate_info = compute_base_rate(closed_prs if (200 <= p_status < 300 and isinstance(closed_prs, list)) else [])

    files: list[dict[str, Any]] = []
    if pr_number > 0:
        files_url = f"{DEFAULT_API_BASE}/repos/{repo}/pulls/{pr_number}/files?per_page=100"
        f_status, f_body = _github_request("GET", files_url, token)
        if 200 <= f_status < 300 and isinstance(f_body, list):
            files = [item for item in f_body if isinstance(item, dict)]

    score = score_pr_risk(pr, base_rate_info, files)
    comment_body = format_comment_body(repo, score, base_rate_info, audit_url=audit_url)

    comment_result: dict[str, Any] = {"posted": False, "reason": "disabled"}
    if post_comment and pr_number > 0:
        comment_result = upsert_pr_comment(repo, pr_number, comment_body, token)

    print(
        json.dumps(
            {
                "ok": True,
                "repo": repo,
                "pr_number": pr_number,
                "base_rate": base_rate_info,
                "score": score,
                "comment": comment_result,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
