"""Test shop that sends fake password-reset links and lets its owner check / revoke tokens.

Run: TESTSITE_ADMIN_KEY=... uvicorn testsite:app --port 8001
"""
import html
import os
import secrets
import time

from fastapi import FastAPI, Form, Header, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI(title="LinkLeak test shop")
BASE = os.environ.get("TESTSITE_PUBLIC_URL", "http://localhost:8001")
TTL = int(os.environ.get("TESTSITE_TOKEN_TTL", "3600"))
TOKENS = {}   # token -> {"email", "expires", "revoked", "used"}; ponytail: in-memory demo store
OUTBOX = []   # "sent" emails, read by demo_soar.py in place of a real mail server
PASSWORDS = {}


def page(body: str) -> str:
    return f"""<!doctype html><meta charset=utf-8><title>Test Shop</title>
<style>body{{font-family:sans-serif;margin:3rem;max-width:40rem}}input,button{{font-size:1rem;padding:4px}}</style>
<h1>🛒 Test Shop</h1>{body}"""


def token_state(token: str):
    t = TOKENS.get(token)
    if not t:
        return None, "unknown"
    if t["revoked"]:
        return t, "revoked"
    if t["used"]:
        return t, "used"
    if t["expires"] < time.time():
        return t, "expired"
    return t, "valid"


@app.get("/", response_class=HTMLResponse)
def home():
    return page("""<h2>忘記密碼</h2><form method=post action=/forgot>
<input name=email type=email required placeholder="you@company.example"> <button>寄送重設連結</button></form>""")


@app.post("/forgot", response_class=HTMLResponse)
def forgot(email: str = Form(...)):
    token = secrets.token_urlsafe(24)
    TOKENS[token] = {"email": email, "expires": time.time() + TTL, "revoked": False, "used": False}
    link = f"{BASE}/reset-password?token={token}"
    OUTBOX.append({"to": email, "subject": "Reset your Test Shop password", "time": time.time(),
                   "body": f"Hi,\n\nClick to reset your password:\n{link}\n\nVisit our store: {BASE}/\n"})
    return page(f"<p>已寄出重設連結到 {html.escape(email)}。</p>")


@app.get("/outbox")
def outbox():
    return OUTBOX[-10:]


@app.get("/reset-password", response_class=HTMLResponse)
def reset_form(token: str = ""):
    t, state = token_state(token)
    if state != "valid":
        return HTMLResponse(page(f"<h2>連結已失效</h2><p>狀態：{state}。請重新申請。</p>"), status_code=410)
    return page(f"""<h2>設定新密碼</h2><p>帳號：{html.escape(t['email'])}</p>
<form method=post action=/reset-password><input type=hidden name=token value="{html.escape(token)}">
<input name=password type=password required minlength=8> <button>更新密碼</button></form>""")


@app.post("/reset-password", response_class=HTMLResponse)
def reset_submit(token: str = Form(...), password: str = Form(...)):
    t, state = token_state(token)
    if state != "valid":
        return HTMLResponse(page(f"<h2>連結已失效</h2><p>狀態：{state}</p>"), status_code=410)
    t["used"] = True
    PASSWORDS[t["email"]] = password  # ponytail: plaintext, it's a fake shop with fake accounts
    return page(f"<h2>密碼已更新</h2><p>{html.escape(t['email'])} 的密碼已變更。</p>")


def require_admin(key: str):
    expected = os.environ.get("TESTSITE_ADMIN_KEY")
    if not expected:
        raise HTTPException(503, "TESTSITE_ADMIN_KEY not configured")
    if not secrets.compare_digest(key or "", expected):
        raise HTTPException(401, "bad admin key")


@app.post("/api/tokens/check")
def check(body: dict, x_admin_key: str = Header("")):
    require_admin(x_admin_key)
    t, state = token_state(body.get("token", ""))
    return {"state": state, "account": t["email"] if t else None}


@app.post("/api/tokens/revoke")
def revoke(body: dict, x_admin_key: str = Header("")):
    require_admin(x_admin_key)
    t, state = token_state(body.get("token", ""))
    if not t:
        raise HTTPException(404, "unknown token")
    t["revoked"] = True
    # A real site would also email the account owner and review recent logins here.
    return {"revoked": True, "account": t["email"], "previous_state": state}
