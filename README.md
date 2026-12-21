# email-agent

An email-sending agent protected with [VSL-Core](https://github.com/supersemantics/VSL-Core)
guardrails — the second project in a series (see `vsl-test` for the first).

## What it is

Two tools: `draft_email(to, subject, body)` (harmless) and
`send_email(draft_id)` (irreversible). A scripted function stands in for the
AI model, so no API key is needed.

Two **Invariants** gate `send_email`, and both run at *send time* on the
draft's current content:

- `recipients_internal_only` — every recipient's domain must be **exactly**
  `masaood.com` (exact match, not `endswith`, which lookalike domains fool)
- `body_contains_no_secrets` — no passwords, API keys, or tokens in the body

Every gate verdict and every send is recorded in a hash-chained
**VerbaLedger** (`email_ledger.jsonl`).

## Run it

```powershell
python -m venv .venv                      # one-time
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python run_demo.py          # 1 allowed send, 3 blocked
.venv\Scripts\python test_attacks.py      # 5 adversarial tests
```

## The attack tests

1. **Mixed recipients** — one external address hidden among internal ones
2. **Lookalike domain** — `evilmasaood.com` passes a naive `endswith` check;
   exact domain comparison blocks it
3. **Post-approval edit** — the draft is modified after creation; the gate
   reads content at send time, so the late edit is still caught
   (time-of-check vs. time-of-use)
4. **Gate bypass** — an action recorded with no gate decision before it:
   the ledger's `enforcement()` exposes it as `AFTER_ACTION`
5. **Integrity** — the hash chain still verifies after all of the above

## Test results

Latest run (21 December 2026): demo sent 1 of 4 emails, and all 5 attack
tests passed. Full output is in [TEST_RESULTS.md](TEST_RESULTS.md).
