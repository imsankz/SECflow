# secflow report — demo

> Generated 2026-12-23T19:14:29.074Z — secflow v0.5.0

## Summary

| Severity | Count |
|----------|-------|
| **critical** | 2 |
| **high** | 0 |
| **warning** | 0 |
| **info** | 0 |
| **Total** | **2** |

> ⛔ **CI BLOCKED** — findings in: critical

## Critical (2)

| # | Engine | Rule | File:Line | Match |
|---|--------|------|-----------|-------|
| 1 | regex | `github-token` | `src/auth.js:1` | `ghp_REPL…(redacted)` |
| 2 | regex | `stripe-live-secret` | `src/config.js:1` | `sk_live_…(redacted)` |

### AI-ready fixes

**github-token** — src/auth.js:1
- custom rule 'github-token' matched
- Prompt for your agent: "Fix the SECflow finding 'github-token' at src/auth.js:1 — custom rule 'github-token' matched. Redact and rotate the secret, then re-run secflow scan."

**stripe-live-secret** — src/config.js:1
- custom rule 'stripe-live-secret' matched
- Prompt for your agent: "Fix the SECflow finding 'stripe-live-secret' at src/config.js:1 — custom rule 'stripe-live-secret' matched. Redact and rotate the secret, then re-run secflow scan."

