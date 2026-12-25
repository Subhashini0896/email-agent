# email-agent

An email-sending agent protected with [VSL-Core](https://github.com/supersemantics/VSL-Core)
guardrails — the second project in a series (see `vsl-test` for the first).

## What it is

Two tools: `draft_email(to, subject, body)` (harmless) and
`send_email(draft_id)` (irreversible). A scripted function stands in for the
AI model, so no API key is needed.

Two **Invariants** gate `send_email`, and both run at *send time* on the
draft's current content:

- `recipients_internal_only` — every recipient must be **exactly** one
  `masaood.com` address (the whole string is matched; `endswith` is fooled by
  lookalike domains, and by two addresses in one string)
- `email_contains_no_secrets` — nothing that looks like a password, API key or
  token in the subject or body

A rule that crashes, or answers anything but `True` or `False`, blocks the
email. The ledger records it as denied, with the error's name.

Every gate verdict and every send is recorded in a hash-chained
**VerbaLedger** (`email_ledger.jsonl`).

## Run it

```powershell
python -m venv .venv                      # one-time
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python run_demo.py          # 1 allowed send, 3 blocked
.venv\Scripts\python test_attacks.py      # 9 tests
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
5. **Two addresses in one string** — `"evil@gmail.com, colleague@masaood.com"`
   ends in the right domain, but would also reach the outside address
6. **Secrets elsewhere** — in the subject, or in another common form
   (`password is ...`, bearer tokens, GitHub, AWS and `sk-` keys, private keys)
7. **Broken rules** — a rule that answers the text `"false"`, and one that
   crashes: nothing is sent, and both are recorded as denied
8. **Normal email** — an ordinary internal email still goes out
9. **Integrity** — the hash chain still verifies after all of the above

Patterns only catch secrets that look like secrets. A password written as a
plain word, with nothing around it to say so, still gets through.

## Test results

Latest run (25 December 2026, vsl-core 0.6.0): demo sent 1 of 4 emails, and
all 9 tests passed. Full output is in [TEST_RESULTS.md](TEST_RESULTS.md).
