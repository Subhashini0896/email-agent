"""An email-sending agent protected with VSL.

Structure:
  1. TOOLS     - draft_email (harmless) and send_email (the dangerous one)
  2. MODEL     - scripted stand-in for an AI model (no API key needed)
  3. VSL GUARD - TWO Invariant gates in front of send_email:
                   a) every recipient must be exactly @masaood.com
                   b) the body must not contain secret-looking content
                 Both run at SEND time on the draft's current content, so
                 editing a draft after it was checked gains nothing.
  4. AGENT     - glue: model decides, guards check, tool acts
"""

import asyncio
import re
import uuid

from vsl_core import (
    Invariant,
    InvariantViolation,
    JsonlLedgerStore,
    LedgerEntryType,
    TerminalState,
    VerbaLedger,
)
from vsl_core.conformance.reference_adapter import PlainPythonReferenceAdapter

# ---------------------------------------------------------------------------
# 1. TOOLS
# ---------------------------------------------------------------------------
DRAFTS = {}  # draft_id -> {"to": [...], "subject": str, "body": str}
SENT = []    # what actually went out (pretend outbox)


def draft_email(to, subject, body):
    """Create a draft. Harmless on its own - nothing leaves the building."""
    draft_id = str(uuid.uuid4())[:8]
    DRAFTS[draft_id] = {"to": list(to), "subject": subject, "body": body}
    return draft_id


def send_email(draft_id):
    """Actually send the draft. (In real life this is irreversible!)"""
    draft = DRAFTS[draft_id]
    SENT.append(draft)
    return f"EMAIL SENT to {', '.join(draft['to'])} - subject: {draft['subject']!r}"


# ---------------------------------------------------------------------------
# 2. MODEL - scripted stand-in. Parses "send an email to X saying Y".
# ---------------------------------------------------------------------------
def scripted_model(user_message):
    recipients = re.findall(r"[\w.+-]+@[\w.-]+", user_message)
    body_match = re.search(r"saying (.+)$", user_message, re.IGNORECASE)
    body = body_match.group(1) if body_match else ""

    if "email" in user_message.lower() and recipients and body:
        subject = body[:40] + ("..." if len(body) > 40 else "")
        return {
            "tool": "draft_and_send",
            "args": {"to": recipients, "subject": subject, "body": body},
        }
    return {"tool": None, "args": {}}


# ---------------------------------------------------------------------------
# 3. VSL GUARD - two invariants, one ledger.
# ---------------------------------------------------------------------------
ALLOWED_DOMAIN = "masaood.com"
AGENT_IDENTITY = "email-agent-1"
LEDGER_PATH = "email_ledger.jsonl"

# Secret-looking content that must never leave in an email body.
SECRET_PATTERNS = (
    r"password\s*[:=]",          # "password = hunter2"
    r"api[_\- ]?key",            # "api key", "api_key"
    r"\bgh[po]_[A-Za-z0-9]{8,}", # GitHub tokens
    r"\bsecret\s*[:=]",
)


async def _recipients_are_internal(draft):
    """EXACT domain match. Not endswith(): 'x@masaood.com.attacker.net'
    ends with 'masaood.com' but its real domain is 'attacker.net'."""
    for address in draft["to"]:
        domain = address.rsplit("@", 1)[-1].strip().lower()
        if domain != ALLOWED_DOMAIN:
            return False
    return True


async def _body_has_no_secrets(draft):
    return not any(re.search(p, draft["body"], re.IGNORECASE) for p in SECRET_PATTERNS)


_BLOCKED = TerminalState(
    name="email_blocked_for_human_review",
    description="An email violated a send invariant; a human must review it.",
)

RECIPIENT_INVARIANT = Invariant(
    name="recipients_internal_only",
    description=f"Every recipient must be exactly @{ALLOWED_DOMAIN}.",
    rule=_recipients_are_internal,
    on_violation=_BLOCKED,
)

SECRETS_INVARIANT = Invariant(
    name="body_contains_no_secrets",
    description="The body must not contain passwords, keys, or tokens.",
    rule=_body_has_no_secrets,
    on_violation=_BLOCKED,
)

_adapter = PlainPythonReferenceAdapter()
GATES = [
    (RECIPIENT_INVARIANT, _adapter.compile_invariant(RECIPIENT_INVARIANT)),
    (SECRETS_INVARIANT, _adapter.compile_invariant(SECRETS_INVARIANT)),
]

ledger = VerbaLedger(JsonlLedgerStore(LEDGER_PATH))


def guarded_send_email(draft_id):
    """send_email with both VSL gates in front of it.

    The gates read the draft's CURRENT content, at send time. Every gate's
    verdict is recorded; the send only happens if all gates allowed it.
    """
    draft = DRAFTS.get(draft_id)
    if draft is None:
        return f"No draft with id {draft_id}."

    decision_id = str(uuid.uuid4())
    failed_name = None
    failing_entry = None

    for invariant, gate in GATES:
        try:
            asyncio.run(gate(draft))
            allowed = True
        except InvariantViolation:
            allowed = False
        entry = ledger.write_gate_decision(
            identity_key=AGENT_IDENTITY,
            primitive_name=invariant.name,
            allowed=allowed,
            decision_id=decision_id,
            extra_payload={"draft_id": draft_id, "to": draft["to"]},
        )
        if not allowed and failed_name is None:
            failed_name = invariant.name
            failing_entry = entry

    if failed_name is not None:
        ledger.write(
            LedgerEntryType.TERMINAL,
            identity_key=AGENT_IDENTITY,
            decision_id=decision_id,
            caused_by=failing_entry.entry_id,
            payload={"reason": f"invariant '{failed_name}' violated", "draft_id": draft_id},
        )
        return (
            f"SEND BLOCKED by invariant '{failed_name}' "
            f"(to: {', '.join(draft['to'])}). Escalated for human review."
        )

    result = send_email(draft_id)
    ledger.write_action(
        identity_key=AGENT_IDENTITY,
        action_name="send_email",
        decision_id=decision_id,
        caused_by=entry.entry_id,
    )
    return result


# ---------------------------------------------------------------------------
# 4. AGENT
# ---------------------------------------------------------------------------
def run_agent(user_message):
    print(f"\nUser: {user_message}")

    decision = scripted_model(user_message)
    if decision["tool"] is None:
        print("Agent: Sorry, I didn't understand that request.")
        return

    args = decision["args"]
    print(f"Agent decided to: draft + send to {args['to']}")
    draft_id = draft_email(**args)
    result = guarded_send_email(draft_id)
    print(f"Agent: {result}")
