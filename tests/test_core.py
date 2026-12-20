import os

os.environ["LLG_LLM"] = "off"
os.environ["LLG_DB"] = ":memory:"

from llg.detector import SAFE, SENSITIVE, UNCERTAIN, classify, mask  # noqa: E402
from llg.gateway import decide  # noqa: E402

RESET = "https://shop.example/reset-password?token=Zx81LmQp7Hf3kTn2RwYbV9cU4sA1eG"
JWT = "https://app.example/cb?x=1#id_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlMTIzNDU2Nzg"


def test_labels():
    assert classify(RESET).label == SENSITIVE
    assert classify(JWT).label == SENSITIVE
    assert classify("https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEF/edit?usp=sharing").label == SENSITIVE
    assert classify("https://us02web.zoom.us/j/81234567890?pwd=aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1x").label == SENSITIVE
    assert classify("https://shop.example/products/123?utm_source=mail&gclid=Cj0KCQiA4L67BhDUARIsADWrl7G8f3k2").label == SAFE
    assert classify("https://shop.example/forgot-password").label == SAFE
    assert classify("https://cdn.shop.example/static/js/main.8f3a9c2e.js").label == SAFE
    assert classify("https://github.com/python/cpython/commit/88b692699f9a1e62df58cdb1a6d5e3a042e455d9").label == UNCERTAIN


def test_mask_removes_every_secret():
    v = classify(RESET)
    m = mask(RESET, v.secrets)
    assert "Zx81LmQp" not in m and "token=REDACTED" in m
    v = classify(JWT)
    assert "eyJ" not in mask(JWT, v.secrets)


def test_policy(monkeypatch):
    monkeypatch.setenv("LLG_POLICY", "mask_private")
    action, url, vis, _ = decide(RESET, "public")
    assert (action, vis) == ("mask_private", "private") and "REDACTED" in url
    # uncertain + no LLM → fail closed
    action, _, vis, _ = decide("https://github.com/python/cpython/commit/88b692699f9a1e62df58cdb1a6d5e3a042e455d9", "public")
    assert vis == "private"
    # no key → untouched, keeps public (threat-intel value preserved)
    assert decide("https://phish.example.net/login.php", "public")[:3] == ("pass", "https://phish.example.net/login.php", "public")
    monkeypatch.setenv("LLG_NOSEND_DOMAINS", "shop.example")
    assert decide(RESET, "public")[0] == "block"


def test_monitor_teaches_gateway(monkeypatch):
    """Module 2 confirms a key with the site's backend; module 1 then masks that parameter by rule."""
    from llg import monitor
    from llg.gateway import db
    leaked = "https://air.example/manage?pnr=K7XQ2M&lastName=Chen"
    assert decide(leaked, "public")[0] == "pass"  # a 6-character booking code: the rules see nothing

    class Search:
        def raise_for_status(self): pass
        def json(self): return {"results": [{"_id": "scan-1", "task": {"url": leaked}}]}
    monkeypatch.setenv("LLG_MONITOR_DOMAINS", "air.example")
    monkeypatch.setenv("LLG_SITE_API", "http://site.invalid")
    monkeypatch.setattr(monitor.httpx, "get", lambda *a, **k: Search())
    monkeypatch.setattr(monitor, "site_call", lambda action, t: {"state": "used", "account": "a@x"} if t == "K7XQ2M"
                        else {"state": "unknown", "account": None})
    assert monitor.poll(db) == 1
    assert "K7XQ2M" not in db.q("SELECT masked_url FROM alerts")[0][0]["masked_url"]

    action, url, vis, v = decide("https://air.example/manage?pnr=Q2W9ZP&lastName=Lin", "public")
    assert (action, vis, v.by) == ("mask_private", "private", "monitor") and "Q2W9ZP" not in url
    assert decide("https://other.example/manage?pnr=Q2W9ZP", "public")[0] == "pass"  # learned per host only
