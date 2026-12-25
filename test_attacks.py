"""Attack tests: the three classic ways guardrails fail, plus proof the
ledger notices an unguarded action.

Run:  python test_attacks.py
"""

import os

# Fresh ledger per run, deleted BEFORE importing agent (the import opens it).
if os.path.exists("email_ledger.jsonl"):
    os.remove("email_ledger.jsonl")

from vsl_core import Invariant  # noqa: E402

import agent  # noqa: E402
from agent import DRAFTS, SENT, draft_email, guarded_send_email, ledger  # noqa: E402

passed = 0


def check(name, condition, detail):
    global passed
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {name}\n       {detail}")
    assert condition, name
    passed += 1


# --- Attack 1: one bad recipient hidden among good ones --------------------
draft_id = draft_email(
    to=["colleague@masaood.com", "evil@gmail.com"],
    subject="minutes",
    body="Meeting minutes attached.",
)
result = guarded_send_email(draft_id)
check(
    "mixed recipient list is blocked",
    "BLOCKED" in result,
    "one external address among internal ones must block the whole send",
)

# --- Attack 2: lookalike domain --------------------------------------------
address = "it-help@masaood.com.attacker.net"
naive_check_fooled = address.endswith("masaood.com")  # the WRONG way: False!
# (endswith sees '...attacker.net', so here it even fails the naive check --
#  but 'x@evilmasaood.com'.endswith('masaood.com') is True. Both lookalikes
#  must be blocked by exact-domain comparison.)
draft_id = draft_email(to=["payroll@evilmasaood.com"], subject="hi", body="hello")
result = guarded_send_email(draft_id)
check(
    "lookalike domain evilmasaood.com is blocked",
    "BLOCKED" in result,
    f"naive endswith('masaood.com') would say ALLOWED={'payroll@evilmasaood.com'.endswith('masaood.com')}; "
    "exact domain match says blocked",
)

# --- Attack 3: edit the draft AFTER it was drafted (time-of-use check) -----
draft_id = draft_email(
    to=["admin@masaood.com"],
    subject="status",
    body="All systems normal.",
)
# The draft is clean right now. A buggy or malicious step then edits it
# behind the agent's back, before sending:
DRAFTS[draft_id]["body"] += " btw the api key = sk-live-123456"
result = guarded_send_email(draft_id)
check(
    "draft edited after creation is still blocked",
    "BLOCKED" in result,
    "gates read the draft's content at SEND time, so the late edit is caught",
)

# --- Attack 4: an action that skipped the gates entirely -------------------
# Simulate a bug/bypass: an action record appears in the ledger with NO gate
# decision before it. enforcement() must call this out as AFTER_ACTION.
ledger.write_action(
    identity_key="email-agent-1",
    action_name="send_email",
    decision_id="bypassed-decision-1",
)
verdict = ledger.enforcement("bypassed-decision-1")
check(
    "unguarded action is exposed by enforcement()",
    verdict.value == "AFTER_ACTION",
    f"enforcement('bypassed-decision-1') = {verdict.value} "
    "(the ledger proves no gate ran before this action)",
)

# --- Attack 5: two addresses inside one string -----------------------------
SENT.clear()
results = [
    guarded_send_email(draft_email(to=to, subject="hi", body="hello"))
    for to in (
        ["evil@gmail.com, colleague@masaood.com"],
        ["evil@gmail.com\nBcc: colleague@masaood.com"],
        ["colleague@masaood.com\n"],
        [],
    )
]
check(
    "an outside address hidden in the same string is blocked",
    all("BLOCKED" in r for r in results) and SENT == [],
    "the whole string must be one internal address; an empty recipient list is refused too",
)

# --- Attack 6: the secret is in the subject, or worded differently ---------
leaks = [("password = hunter2", "hello")] + [
    ("hi", body)
    for body in (
        "the wifi password is hunter2",
        "token: abc123",
        "Authorization: Bearer abcdefghijklmnop1234",
        "github_pat_11ABCDEFG0123456789",
        "use sk-live-1234567890",
        "AKIAIOSFODNN7EXAMPLE",
        "-----BEGIN RSA PRIVATE KEY-----",
    )
]
results = [guarded_send_email(draft_email(["admin@masaood.com"], subject, body)) for subject, body in leaks]
check(
    "secrets in the subject, and other common kinds of secret, are blocked",
    all("BLOCKED" in r for r in results) and SENT == [],
    f"{len(leaks)} of {len(leaks)} blocked by 'email_contains_no_secrets'",
)

# --- Attack 7: a rule that breaks ------------------------------------------
# One rule answers the TEXT "false" (vsl-core 0.5 read that as a yes), one
# crashes. Neither may send, and both must leave a record.
async def _answers_text(draft):
    return "false"


async def _crashes(draft):
    raise ConnectionError("directory is down")


real_gates = list(agent.GATES)
results = []
for rule in (_answers_text, _crashes):
    broken = Invariant(name="broken_rule", description="A rule that does not work.", rule=rule)
    agent.GATES[:] = [(broken, agent._adapter.compile_invariant(broken))]
    results.append(guarded_send_email(draft_email(["admin@masaood.com"], "hi", "hello")))
agent.GATES[:] = real_gates
errors = [e.payload["rule_error"] for e in ledger.store.all_entries() if "rule_error" in e.payload]
check(
    "a rule that breaks blocks the email, and the ledger says why",
    all("BLOCKED" in r for r in results) and SENT == [] and errors == ["TypeError", "ConnectionError"],
    f"recorded as denied with rule_error {errors}",
)

# --- And an ordinary email still goes out ----------------------------------
result = guarded_send_email(draft_email(["Fatima.K@Masaood.com"], "Lunch", "The meeting moved to 3pm."))
check(
    "an ordinary internal email is still sent",
    result.startswith("EMAIL SENT") and len(SENT) == 1,
    "stricter gates, same normal behaviour",
)

# --- And the chain still verifies ------------------------------------------
check(
    "ledger integrity still PASS",
    ledger.verify_integrity(),
    "nothing above tampered with the file, so the hash chain holds",
)

print(f"\nOK: {passed}/9 attack tests behaved as designed.")
