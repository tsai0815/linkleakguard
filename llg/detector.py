"""Decide whether a URL carries a capability ("key"): rules first, LLM only for the uncertain rest."""
import json
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE = "sensitive"
SAFE = "safe"
UNCERTAIN = "uncertain"

# Query parameter names (or name parts split on _ - .) that carry access rights.
KEY_PARAMS = {
    "token", "key", "apikey", "sig", "signature", "code", "auth", "reset", "pwd", "pass",
    "password", "session", "sessionid", "sid", "secret", "otp", "ticket", "invite", "magic",
    "access", "credential", "jwt", "hash", "t", "k", "s", "x-amz-signature", "x-amz-credential",
}
# Ad/analytics click IDs: random-looking but grant nothing.
TRACKING_PARAMS = {"gclid", "gbraid", "wbraid", "fbclid", "msclkid", "yclid", "dclid", "igshid", "mc_eid", "mc_cid",
                   "_ga", "_gl", "si", "ref_src", "spm"}
STATIC_EXT_RE = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf)$", re.I)
# Short or common names only count when the value also looks random.
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
RANDOM_CHARS_RE = re.compile(r"^[A-Za-z0-9_\-=.~%+]+$")

# (host regex, path/query regex, reason): links whose path itself is the key.
SENSITIVE_PATHS = [
    (r"", r"/(reset[-_]?password|password[-_/]?reset|forgot[-_]?password|reset)(/|$|\?)", "reset-password path"),
    (r"", r"/(magic[-_]?link|login/(token|link|magic)|verify[-_]?email|confirm[-_]?email|activate|invitation|invite|unsubscribe)(/|$|\?)", "login/verify/invite path"),
    (r"(^|\.)docs\.google\.com$", r"/(document|spreadsheets|presentation|forms|file)/d/", "Google Docs share link"),
    (r"(^|\.)drive\.google\.com$", r"/(file/d/|open\?id=|drive/folders/)", "Google Drive share link"),
    (r"(^|\.)dropbox\.com$", r"/(s|sh|scl/fi|scl/fo)/", "Dropbox share link"),
    (r"(^|\.)zoom\.us$", r"/j/\d+.*[?&]pwd=", "Zoom link with pwd"),
    (r"(^|\.)1drv\.ms$|sharepoint\.com$|onedrive\.live\.com$", r"/", "OneDrive/SharePoint share link"),
    (r"(^|\.)docusign\.(net|com)$", r"/signing/", "DocuSign signing link"),
    (r"(^|\.)we\.tl$|wetransfer\.com$", r"/", "WeTransfer link"),
]


@dataclass
class Verdict:
    label: str                      # SENSITIVE / SAFE / UNCERTAIN (before LLM)
    reasons: list = field(default_factory=list)
    secrets: list = field(default_factory=list)   # the token strings found (for masking / revocation)
    by: str = "rules"               # "rules" or "llm"


def entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def looks_random(s: str, min_len: int = 16, min_entropy: float = 3.3) -> bool:
    """Token-like: long enough, URL-safe charset, mixed character classes, high entropy."""
    if len(s) < min_len or not RANDOM_CHARS_RE.match(s):
        return False
    digit_alpha = any(c.isdigit() for c in s) and any(c.isalpha() for c in s)
    # All-letter tokens need mixed case and no word separators (so "Capability-based_security" is not one).
    mixed_case = len(s) >= 16 and not re.search(r"[-_.]", s) and sum(c.isupper() for c in s) >= 3 \
        and any(c.islower() for c in s)
    return (digit_alpha or mixed_case) and entropy(s) >= min_entropy


def _name_hits(name: str) -> bool:
    n = name.lower()
    return n in KEY_PARAMS or any(p in KEY_PARAMS for p in re.split(r"[_\-.\[\]]", n) if p)


def rule_check(url: str) -> Verdict:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return Verdict(UNCERTAIN, ["unparseable URL"])
    host = (parts.hostname or "").lower()
    strong, weak, secrets = [], [], []

    for m in JWT_RE.finditer(url):
        strong.append("JWT in URL")
        secrets.append(m.group(0))

    params = parse_qsl(parts.query, keep_blank_values=True) + parse_qsl(parts.fragment)  # OAuth puts tokens in #
    for name, value in params:
        if name.lower() in TRACKING_PARAMS or name.lower().startswith("utm_"):
            continue
        if _name_hits(name) and (looks_random(value, 8, 2.5) or JWT_RE.fullmatch(value)):
            strong.append(f"key-like param '{name}'")
            secrets.append(value)
        elif looks_random(value, 20):
            weak.append(f"high-entropy value in '{name}'")
            secrets.append(value)

    path_secrets = [seg for seg in parts.path.split("/") if looks_random(seg, 16) and not STATIC_EXT_RE.search(seg)]
    target = parts.path + ("?" + parts.query if parts.query else "")
    for host_re, path_re, reason in SENSITIVE_PATHS:
        if (not host_re or re.search(host_re, host)) and re.search(path_re, target, re.I):
            # A generic keyword (e.g. /reset-password) with no random string beside it is just the form page.
            if host_re or path_secrets or secrets:
                strong.append(reason)
    if path_secrets:
        (strong if strong else weak).append("high-entropy path segment")
        secrets.extend(path_secrets)

    secrets = list(dict.fromkeys(secrets))
    if strong:
        return Verdict(SENSITIVE, strong + weak, secrets)
    if weak:
        return Verdict(UNCERTAIN, weak, secrets)
    return Verdict(SAFE, [], [])


LLM_PROMPT = """You are a filter in front of a public URL-scanning service. Decide whether this URL is a
capability URL: one whose possession alone grants access to an account, a private document, personal
data, or an action (password reset, magic login, document share, booking lookup, signed download,
meeting with embedded password, unsubscribe/preferences with a personal token).
Ordinary pages, tracking/analytics IDs, cache-busting hashes, public commits and content IDs are NOT.

URL: {url}
Rule-layer notes: {notes}"""

LLM_SCHEMA = {
    "type": "object",
    "properties": {"sensitive": {"type": "boolean"}, "reason": {"type": "string"}},
    "required": ["sensitive", "reason"],
    "additionalProperties": False,
}


@lru_cache(maxsize=4096)
def llm_check(url: str, notes: str) -> tuple:
    """Returns (sensitive: bool | None, reason). None = LLM unavailable or declined.

    LLG_LLM: off | on / anthropic (Claude, default) | gemini (Gemini API, free tier works).
    """
    provider = os.environ.get("LLG_LLM", "on")
    if provider == "off":
        return None, "LLM disabled"
    prompt = LLM_PROMPT.format(url=url, notes=notes)
    try:
        if provider == "gemini":
            from google import genai
            # reads GEMINI_API_KEY; keep the ref: a GC'd client closes its connection.
            # No retries, 20 s cap: a 429/5xx should fail closed now, not stall the submission for minutes.
            client = genai.Client(http_options={"timeout": 20_000, "retry_options": {"attempts": 1}})
            resp = client.models.generate_content(
                model=os.environ.get("LLG_GEMINI_MODEL", "gemini-3.5-flash-lite"),
                contents=prompt,
                config={"response_mime_type": "application/json", "response_json_schema": LLM_SCHEMA},
            )
            text = resp.text or ""  # None when Gemini blocks the prompt: unparseable → fail closed
        else:
            import anthropic
            resp = anthropic.Anthropic().beta.messages.create(
                model=os.environ.get("LLG_LLM_MODEL", "claude-opus-5-5"),
                max_tokens=2048,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                output_config={"effort": "low", "format": {"type": "json_schema", "schema": LLM_SCHEMA}},
                messages=[{"role": "user", "content": prompt}],
            )
            if resp.stop_reason == "refusal":
                return None, "LLM declined"
            text = next((b.text for b in resp.content if b.type == "text"), "")
    except Exception as e:  # no credentials, network, API error, quota: caller fails closed
        return None, f"LLM error: {type(e).__name__}"
    try:
        data = json.loads(text)
        return bool(data["sensitive"]), str(data["reason"])
    except (ValueError, KeyError, TypeError):
        return None, "LLM returned unparseable output"


def classify(url: str, use_llm: bool = True) -> Verdict:
    v = rule_check(url)
    if v.label != UNCERTAIN or not use_llm:
        return v
    sensitive, reason = llm_check(url, "; ".join(v.reasons))
    if sensitive is None:
        v.reasons.append(reason)
        return v  # stays UNCERTAIN; the gateway treats it as sensitive (fail closed)
    return Verdict(SENSITIVE if sensitive else SAFE, v.reasons + [f"LLM: {reason}"], v.secrets, by="llm")


def mask(url: str, secrets: list) -> str:
    """Replace every found secret (query values, path segments, JWTs) with REDACTED."""
    parts = urlsplit(url)
    secret_set = set(secrets)
    query = urlencode([(k, "REDACTED" if v in secret_set else v)
                       for k, v in parse_qsl(parts.query, keep_blank_values=True)], safe="")
    path = "/".join("REDACTED" if seg in secret_set else seg for seg in parts.path.split("/"))
    out = urlunsplit((parts.scheme, parts.netloc, path, query, ""))  # fragment dropped: may hold tokens
    for s in secrets:  # JWTs or values embedded elsewhere
        out = out.replace(s, "REDACTED")
    return out
