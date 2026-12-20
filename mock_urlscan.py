"""Offline stand-in for urlscan.io: the submit + search API subset LinkLeak Guard uses, plus public pages
(recent scans, search, scan detail) like the ones an attacker would browse.

Lets the demo show a leak without putting even fake tokens on the real public feed.
Run: uvicorn mock_urlscan:app --port 8002
"""
import html
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from fastapi import Body, FastAPI, Query
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(title="mock urlscan")
SCANS = []  # ponytail: in-memory, resets on restart; it's a demo double
TZ = timezone(timedelta(hours=8))


def _add(url, vis, when=None):
    scan = {"uuid": str(uuid.uuid4()), "url": url, "visibility": vis,
            "time": (when or datetime.now(timezone.utc)).isoformat(), "domain": urlsplit(url).hostname or ""}
    SCANS.append(scan)
    return scan


# Background traffic so the public feed looks like a real one (all reserved example domains).
_now = datetime.now(timezone.utc)
for _i, _u in enumerate(["https://login-check.example-bank.test/verify", "https://news.example.com/2026/12/year-end",
                         "http://free-gift.example.net/claim?id=3381", "https://cdn.example.org/assets/app.js",
                         "https://docs.example.com/guide/getting-started", "http://parcel-notice.example.info/track"]):
    _add(_u, "public", _now - timedelta(minutes=40 - _i * 6))


@app.post("/api/v1/scan/")
def submit(body: dict = Body(...)):
    url = body.get("url", "")
    if not url.startswith(("http://", "https://")):
        return JSONResponse({"message": "Missing or invalid URL", "status": 400}, status_code=400)
    scan = _add(url, body.get("visibility", "public"))  # urlscan's documented default is public
    return {"message": "Submission successful", "uuid": scan["uuid"], "visibility": scan["visibility"], "url": url,
            "result": f"/result/{scan['uuid']}/", "api": f"/api/v1/result/{scan['uuid']}/"}


def _public(q: str):
    # Supports the "domain:example.com" form the monitor sends; anything else is a substring match.
    term = q.split("domain:", 1)[1].split()[0] if "domain:" in q else q
    return [s for s in reversed(SCANS) if s["visibility"] == "public" and term.lower() in s["url"].lower()]


@app.get("/api/v1/search/")
def search(q: str = "", size: int = 100):
    hits = _public(q)[:size]
    return {"results": [{"_id": s["uuid"], "task": {"uuid": s["uuid"], "url": s["url"], "time": s["time"],
                                                      "visibility": s["visibility"], "domain": s["domain"]},
                         "page": {"url": s["url"], "domain": s["domain"]}} for s in hits],
            "total": len(hits)}


CSS = """*{box-sizing:border-box} body{margin:0;font:15px/1.55 "Noto Sans TC","Microsoft JhengHei",system-ui,sans-serif;color:#e5e7eb;background:#111827}
header{background:#0b1220;padding:14px 32px;display:flex;align-items:center;gap:14px;border-bottom:1px solid #1f2937}
header a{color:#f9fafb;text-decoration:none;font-weight:800;font-size:21px} header span{color:#fbbf24;font-size:13px;border:1px solid #fbbf24;border-radius:999px;padding:1px 10px}
main{max-width:1180px;margin:0 auto;padding:26px 32px} h2{font-size:18px;margin:26px 0 10px;color:#f3f4f6}
form{display:flex;gap:10px} input{flex:1;padding:13px 16px;border-radius:10px;border:1px solid #374151;background:#1f2937;color:#f9fafb;font:inherit;font-size:16px}
button{padding:0 26px;border:0;border-radius:10px;background:#2563eb;color:#fff;font:inherit;font-weight:700;cursor:pointer}
table{width:100%;border-collapse:collapse;background:#1f2937;border-radius:12px;overflow:hidden} td,th{padding:10px 14px;text-align:left;border-bottom:1px solid #273244}
th{color:#9ca3af;font-weight:500;font-size:13px} td a{color:#93c5fd;word-break:break-all;font-family:ui-monospace,"Cascadia Mono",monospace;font-size:14px}
.pub{display:inline-block;background:#7f1d1d;color:#fecaca;border-radius:999px;padding:0 10px;font-size:12px} .muted{color:#9ca3af}
.box{background:#1f2937;border-radius:12px;padding:22px 26px} .kv{display:grid;grid-template-columns:120px 1fr;gap:10px 16px;margin-top:14px}
.kv a{color:#93c5fd;word-break:break-all;font-family:ui-monospace,monospace}"""


def shell(body: str, q: str = "") -> HTMLResponse:
    return HTMLResponse(f"""<!doctype html><html lang="zh-Hant"><meta charset=utf-8><title>urlscan.io（離線模擬）</title><style>{CSS}</style>
<header><a href="/">🔍 urlscan.io</a><span>離線模擬站 · Demo 專用</span></header><main>
<form action="/"><input name=q value="{html.escape(q)}" placeholder="搜尋公開掃描紀錄，例如 domain:example.com" autocomplete=off><button>搜尋</button></form>
{body}</main></html>""")


def _rows(scans):
    return "".join(f"<tr><td class=muted>{datetime.fromisoformat(s['time']).astimezone(TZ):%H:%M:%S}</td>"
                   f"<td><a href='/result/{s['uuid']}/'>{html.escape(s['url'])}</a></td>"
                   f"<td>{html.escape(s['domain'])}</td><td><span class=pub>公開</span></td></tr>" for s in scans)


@app.get("/", response_class=HTMLResponse)
def page(q: str = Query("")):
    scans = _public(q) if q else _public("")[:12]
    title = f"搜尋「{html.escape(q)}」：{len(scans)} 筆公開紀錄" if q else "最近的公開掃描（任何人都看得到）"
    rows = _rows(scans) or "<tr><td colspan=4 class=muted>沒有公開紀錄</td></tr>"
    return shell(f"<h2>{title}</h2><table><tr><th>時間</th><th>網址</th><th>網域</th><th>可見度</th></tr>{rows}</table>", q)


@app.get("/result/{scan_id}/", response_class=HTMLResponse)
def result(scan_id: str):
    s = next((s for s in SCANS if s["uuid"] == scan_id and s["visibility"] == "public"), None)
    if not s:
        return shell("<h2>找不到這筆掃描（可能不存在或不公開）</h2>")
    u = html.escape(s["url"])
    return shell(f"""<h2>掃描結果</h2><div class=box><span class=pub>公開</span>
<div class=kv><span class=muted>網址</span><a href="{u}" id="target">{u}</a>
<span class=muted>網域</span><span>{html.escape(s['domain'])}</span>
<span class=muted>掃描時間</span><span>{datetime.fromisoformat(s['time']).astimezone(TZ):%Y-%m-%d %H:%M:%S}</span>
<span class=muted>掃描 ID</span><span class=muted>{s['uuid']}</span></div></div>""")
