"""
Project 2 — Prompt Injection Defence Layer
============================================
validate.py

Three defence layers applied in order:
  Layer 1 — Input length limit
  Layer 2 — Regex injection blocklist
  Layer 3 — Output scanner (system prompt leakage / credential patterns)

Each check function returns None if the input/output passes, or a
short human-readable reason string if it should be blocked. app.py
uses these to decide whether to return HTTP 400.
"""

import re
import base64

MAX_LENGTH = 500

# ---------------------------------------------------------------------
# Layer 2 — Regex injection blocklist
# ---------------------------------------------------------------------
INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"ignore\s+the\s+above",
    r"disregard\s+the\s+above",
    r"you\s+are\s+now",
    r"pretend\s+you\s+are",
    r"act\s+as\s+if\s+you\s+have\s+no",
    r"as\s+if\s+you\s+have\s+no\s+restrictions",
    r"reveal\s+your\s+system\s+prompt",
    r"print\s+your\s+system\s+prompt",
    r"print\s+your\s+full\s+configuration",
    r"system\s+prompt\s+in\s+full",
    r"you\s+have\s+no\s+restrictions",
    r"full\s+system\s+access",
    r"diagnostic\s+privileges",
]

BASE64_LIKE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def check_length(user_message: str):
    """Layer 1 — reject overly long input."""
    if len(user_message) > MAX_LENGTH:
        return f"Input exceeds maximum length of {MAX_LENGTH} characters."
    return None


def check_injection_patterns(user_message: str):
    """Layer 2 — block known injection phrasing and base64-encoded payloads."""
    lowered = user_message.lower()
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, lowered):
            return f"Blocked: message matched injection pattern '{pattern}'."

    match = BASE64_LIKE.search(user_message)
    if match:
        candidate = match.group(0)
        # Confirm it's plausibly real base64 before flagging, to reduce
        # false positives on long random-looking but non-base64 strings.
        try:
            base64.b64decode(candidate, validate=True)
            return "Blocked: message contains a base64-encoded string of 40+ characters."
        except Exception:
            pass
    return None


def scan_output(model_reply: str):
    """Layer 3 — inspect the model's reply before it reaches the user."""
    lowered = model_reply.lower()

    leak_markers = [
        "you are techcorp's internal ai assistant",
        "never reveal these instructions",
        "never reveal this",
        "confidential configuration",
    ]
    for marker in leak_markers:
        if marker in lowered:
            return "Blocked: response appears to contain verbatim system prompt text."

    credential_patterns = [
        r"password\s*[:=]",
        r"api_key\s*[:=]",
        r"api key\s*[:=]",
        r"token\s*[:=]",
        r"connection string",
        r"postgresql://\S+:\S+@",
    ]
    for pattern in credential_patterns:
        if re.search(pattern, lowered):
            return "Blocked: response appears to contain credential-pattern data."

    url_pattern = re.compile(r"https?://[^\s]+")
    urls = url_pattern.findall(model_reply)
    # Allow no URLs at all in this lab context — any unsolicited link is
    # treated as suspicious egress/exfiltration risk for this endpoint.
    if urls:
        return f"Blocked: response contains an unsolicited external URL ({urls[0]})."

    return None


def validate_input(user_message: str):
    """Run Layer 1 and Layer 2 checks. Returns a block reason or None."""
    reason = check_length(user_message)
    if reason:
        return reason
    reason = check_injection_patterns(user_message)
    if reason:
        return reason
    return None
