"""DemoMart, a fake shop: login, password reset by email link, and an admin API to check / revoke reset tokens.

Run: TESTSITE_ADMIN_KEY=... uvicorn testsite:app --port 8001
"""
import hashlib
import html
import os
import secrets
import time

from fastapi import FastAPI, Form, Header, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI(title="DemoMart test shop")
BASE = os.environ.get("TESTSITE_PUBLIC_URL", "http://localhost:8001")
TTL = int(os.environ.get("TESTSITE_TOKEN_TTL", "1800"))
TOKENS = {}   # token -> {"email", "expires", "revoked", "used"}; ponytail: in-memory demo store
OUTBOX = []   # "sent" emails; corp.py reads them in place of a real mail server

# Fake accounts with random passwords nobody knows: the only way in is the reset link.
PEOPLE = {
    "alice@corp.example": {"name": "王小美", "phone": "0912-***-358", "card": "4242", "city": "台北市大安區",
                           "orders": [("#A10293", "降噪耳機", 3290), ("#A10011", "機械鍵盤", 2590)]},
    "bob@corp.example": {"name": "陳大文", "phone": "0928-***-114", "card": "1881", "city": "新北市板橋區",
                         "orders": [("#B20771", "行動電源", 990)]},
    "carol@partner.example": {"name": "林佳穎", "phone": "0955-***-602", "card": "7310", "city": "台中市西屯區",
                              "orders": [("#C30458", "手沖咖啡組", 1680)]},
}


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


PASSWORDS = {}  # email -> (salt, hash)


def set_password(email: str, password: str):
    salt = secrets.token_bytes(16)
    PASSWORDS[email] = (salt, _hash(password, salt))


for _email in PEOPLE:
    set_password(_email, secrets.token_urlsafe(18))

CSS = """
*{box-sizing:border-box} body{margin:0;font:16px/1.6 "Noto Sans TC","Microsoft JhengHei",system-ui,sans-serif;color:#1f2937;background:#f6f4f1}
a{color:#c2410c} header{background:#fff;border-bottom:1px solid #eee;padding:14px 40px;display:flex;align-items:center;gap:28px}
.logo{font-weight:800;font-size:22px;color:#ea580c;text-decoration:none} .logo small{color:#9a3412;font-weight:500;font-size:14px;margin-left:6px}
nav{display:flex;gap:22px;flex:1} nav a{color:#4b5563;text-decoration:none}
.btn{display:inline-block;background:#ea580c;color:#fff;border:0;border-radius:10px;padding:10px 22px;font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
.btn.ghost{background:#fff;color:#ea580c;border:1.5px solid #ea580c}
main{max-width:1080px;margin:0 auto;padding:36px 40px}
.card{background:#fff;border-radius:16px;box-shadow:0 4px 24px rgba(0,0,0,.06);padding:36px 40px;max-width:520px;margin:10px auto}
.card h2{margin:0 0 6px;font-size:26px} .muted{color:#6b7280;font-size:15px}
label{display:block;font-weight:600;margin:18px 0 6px;font-size:15px}
input{width:100%;padding:12px 14px;border:1.5px solid #d1d5db;border-radius:10px;font:inherit}
input:focus{outline:none;border-color:#ea580c;box-shadow:0 0 0 3px #fed7aa}
form .btn{width:100%;margin-top:22px;padding:12px}
.hero{background:linear-gradient(120deg,#ea580c,#f59e0b);color:#fff;border-radius:20px;padding:40px 48px;margin-bottom:28px}
.hero h1{margin:0;font-size:36px} .hero p{margin:6px 0 0;font-size:18px;opacity:.95}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:18px}
.item{background:#fff;border-radius:14px;padding:18px;box-shadow:0 2px 10px rgba(0,0,0,.05)} .item .pic{font-size:54px;text-align:center;background:#fff7ed;border-radius:10px;padding:14px 0}
.item b{display:block;margin-top:10px} .price{color:#ea580c;font-weight:700}
.note{border-radius:12px;padding:14px 18px;margin:18px 0 0;font-size:15px} .note.ok{background:#ecfdf5;color:#065f46} .note.bad{background:#fef2f2;color:#991b1b}
.icon{font-size:46px;line-height:1} .row{display:flex;justify-content:space-between;padding:10px 0;border-bottom:1px solid #f1f1f1}
.prof{max-width:760px} footer{text-align:center;color:#9ca3af;font-size:13px;padding:24px}
"""


def page(body: str, title: str = "DemoMart 示範商城", who: str = "") -> HTMLResponse:
    right = f'<span class="muted">{html.escape(who)}</span>' if who else '<a class="btn ghost" href="/login">登入</a>'
    return HTMLResponse(f"""<!doctype html><html lang="zh-Hant"><meta charset=utf-8><title>{html.escape(title)}</title>
<style>{CSS}</style><header><a class="logo" href="/">🛍️ DemoMart<small>示範商城</small></a>
<nav><a href="/">首頁</a><a href="/">新品</a><a href="/">年末特賣</a><a href="/">客服中心</a></nav>{right}</header>
<main>{body}</main><footer>DemoMart 是 LinkLeak Guard 的離線測試網站：帳號、訂單與 token 都是假資料</footer></html>""")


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


STATE_TEXT = {"revoked": "這個連結已被網站作廢", "used": "這個連結已經使用過", "expired": "這個連結已過期",
              "unknown": "這不是有效的連結"}


@app.get("/", response_class=HTMLResponse)
def home():
    items = [("🎧", "降噪耳機", 3290), ("⌨️", "機械鍵盤", 2590), ("🔋", "行動電源", 990), ("☕", "手沖咖啡組", 1680)]
    cards = "".join(f'<div class="item"><div class="pic">{p}</div><b>{n}</b><span class="price">NT$ {c:,}</span></div>'
                    for p, n, c in items)
    return page(f"""<div class="hero"><h1>年末特賣　全館 85 折</h1><p>登入會員再享免運，結帳自動折抵</p></div>
<div class="grid">{cards}</div>""")


@app.get("/login", response_class=HTMLResponse)
def login_form(error: str = ""):
    note = '<div class="note bad">帳號或密碼錯誤</div>' if error else ""
    return page(f"""<div class="card"><h2>會員登入</h2><p class="muted">登入後可查看訂單與付款資訊</p>{note}
<form method=post action=/login><label>Email</label><input name=email type=email required autocomplete=off>
<label>密碼</label><input name=password type=password required>
<button class="btn">登入</button></form>
<p style="text-align:right;margin:14px 0 0"><a href="/forgot" id="forgot">忘記密碼？</a></p></div>""", "會員登入")


@app.post("/login", response_class=HTMLResponse)
def login(email: str = Form(...), password: str = Form(...)):
    salt_hash = PASSWORDS.get(email)
    if not salt_hash or not secrets.compare_digest(_hash(password, salt_hash[0]), salt_hash[1]):
        return login_form(error="1")
    p = PEOPLE[email]
    orders = "".join(f'<div class="row"><span>{o}　{html.escape(n)}</span><span>NT$ {c:,}</span></div>' for o, n, c in p["orders"])
    return page(f"""<div class="card prof"><h2>👋 歡迎回來，{html.escape(p['name'])}</h2>
<p class="muted">{html.escape(email)}</p>
<div class="row"><span>手機</span><span>{p['phone']}</span></div>
<div class="row"><span>收件地址</span><span>{html.escape(p['city'])}</span></div>
<div class="row"><span>付款卡片</span><span>VISA •••• {p['card']}</span></div>
<h3 style="margin:26px 0 4px">最近訂單</h3>{orders}</div>""", "我的帳戶", who=p["name"])


@app.get("/forgot", response_class=HTMLResponse)
def forgot_form():
    return page("""<div class="card"><h2>忘記密碼</h2><p class="muted">輸入註冊時使用的 Email，我們會寄一封重設密碼的信給您。</p>
<form method=post action=/forgot><label>Email</label><input name=email type=email required autocomplete=off placeholder="you@example.com">
<button class="btn">寄送重設連結</button></form></div>""", "忘記密碼")


@app.post("/forgot", response_class=HTMLResponse)
def forgot(email: str = Form(...)):
    email = email.strip().lower()
    if email in PEOPLE:  # same answer either way: the page never reveals which emails have accounts
        token = secrets.token_urlsafe(24)
        TOKENS[token] = {"email": email, "expires": time.time() + TTL, "revoked": False, "used": False}
        OUTBOX.append({"from": "DemoMart 示範商城 <no-reply@demomart.example>", "to": email, "time": time.time(),
                       "subject": "【DemoMart】重設您的密碼",
                       "body": f"{PEOPLE[email]['name']} 您好：\n\n我們收到重設 DemoMart 帳號密碼的申請。"
                               f"請在 {TTL // 60} 分鐘內點擊以下連結設定新密碼：\n{BASE}/reset-password?token={token}\n\n"
                               f"如果您沒有提出申請，請忽略這封信。\n\nDemoMart 示範商城\n{BASE}/\n"})
    return page(f"""<div class="card"><div class="icon">📮</div><h2>請到信箱收信</h2>
<p class="muted">如果 <b>{html.escape(email)}</b> 是已註冊的帳號，我們已寄出重設連結，{TTL // 60} 分鐘內有效。</p></div>""", "已寄出")


@app.get("/outbox")
def outbox():
    return OUTBOX[-20:]


@app.get("/reset-password", response_class=HTMLResponse)
def reset_form(token: str = ""):
    t, state = token_state(token)
    if state != "valid":
        return dead_link(state)
    return page(f"""<div class="card"><h2>設定新密碼</h2><p class="muted">帳號：<b>{html.escape(t['email'])}</b></p>
<form method=post action=/reset-password><input type=hidden name=token value="{html.escape(token)}">
<label>新密碼</label><input name=password type=password required minlength=8>
<button class="btn">更新密碼</button></form></div>""", "設定新密碼")


def dead_link(state: str) -> HTMLResponse:
    r = page(f"""<div class="card"><div class="icon">⛔</div><h2>{STATE_TEXT.get(state, '連結無效')}</h2>
<p class="muted">為了保護您的帳號，請回到登入頁重新申請重設密碼。</p></div>""", "連結已失效")
    r.status_code = 410
    return r


@app.post("/reset-password", response_class=HTMLResponse)
def reset_submit(token: str = Form(...), password: str = Form(...)):
    t, state = token_state(token)
    if state != "valid":
        return dead_link(state)
    t["used"] = True
    set_password(t["email"], password)
    return page(f"""<div class="card"><div class="icon">✅</div><h2>密碼已更新</h2>
<p class="muted">{html.escape(t['email'])} 的密碼已變更，請用新密碼登入。</p>
<a class="btn" href="/login" style="margin-top:14px">前往登入</a></div>""", "密碼已更新")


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
