"""Attack tests: the three classic ways guardrails fail, plus proof the
ledger notices an unguarded action.

Run:  python test_attacks.py
"""

from agent import DRAFTS, draft_email, guarded_send_email, ledger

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

# --- And the chain still verifies ------------------------------------------
check(
    "ledger integrity still PASS",
    ledger.verify_integrity(),
    "nothing above tampered with the file, so the hash chain holds",
)

print(f"\nOK: {passed}/5 attack tests behaved as designed.")
