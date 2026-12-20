"""A company's mail + SOAR, for the demo: webmail for its users, and a playbook that submits every URL
in incoming mail for a public scan, either straight to the scanner or through LinkLeak Guard.

Run: CORP_DOMAIN=corp.example uvicorn corp:app --port 8003     (one process per company)
  /mail?user=alice@corp.example   webmail
  /soar                           SOAR console: playbook setting + every submission it made
"""
import html
import json
import os
import re
import threading
import time
from contextlib import asynccontextmanager

import httpx
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse

DOMAIN = os.environ.get("CORP_DOMAIN", "corp.example")
NAME = os.environ.get("CORP_NAME", DOMAIN)
SHOP = os.environ.get("SHOP_API", "http://localhost:8001")            # stands in for the mail server
ROUTES = {"direct": os.environ.get("CORP_DIRECT_SCAN", "http://localhost:8002"),
          "guard": os.environ.get("CORP_GUARD_SCAN", "http://localhost:8000")}
STATE = {"route": os.environ.get("CORP_ROUTE", "direct")}
URL_RE = re.compile(r"https?://[^\s<>\"']+")
MAIL, RUNS, SEEN = [], [], set()  # ponytail: in-memory demo state


def submit(url: str) -> dict:
    route = STATE["route"]
    try:
        r = httpx.post(f"{ROUTES[route]}/api/v1/scan/", json={"url": url, "visibility": "public"}, timeout=30)
        data = r.json()
    except (httpx.HTTPError, ValueError) as e:
        return {"url": url, "route": route, "error": type(e).__name__}
    g = data.get("linkleakguard") or {}
    return {"url": url, "route": route, "status": r.status_code, "sent_url": data.get("url"),
            "visibility": data.get("visibility") or g.get("visibility"), "action": g.get("action", "sent as-is")}


def deliver_once():
    """Fetch new mail for our domain and run the playbook on it, as a mail-security SOAR would on arrival."""
    for m in httpx.get(f"{SHOP}/outbox", timeout=10).json():
        key = (m["time"], m["to"])
        if key in SEEN or not m["to"].endswith("@" + DOMAIN):
            continue
        SEEN.add(key)
        MAIL.append(m)
        RUNS.append({"time": time.time(), "to": m["to"], "subject": m["subject"],
                     "results": [submit(u) for u in URL_RE.findall(m["body"])]})


def loop(stop):
    while not stop.is_set():
        try:
            deliver_once()
        except httpx.HTTPError:
            pass  # shop not up yet
        stop.wait(1)


@asynccontextmanager
async def lifespan(app):
    stop = threading.Event()
    threading.Thread(target=loop, args=(stop,), daemon=True).start()
    yield
    stop.set()


app = FastAPI(title=f"{NAME} mail + SOAR", lifespan=lifespan)


@app.get("/api/mail")
def mail(user: str):
    return [m for m in MAIL if m["to"] == user][::-1]


@app.get("/api/runs")
def runs():
    return {"route": STATE["route"], "routes": ROUTES, "runs": RUNS[::-1]}


@app.post("/api/route")
def set_route(body: dict = Body(...)):
    if body.get("route") not in ROUTES:
        raise HTTPException(400, "route must be direct or guard")
    STATE["route"] = body["route"]
    return {"route": STATE["route"]}


CSS = """*{box-sizing:border-box} body{margin:0;font:15px/1.55 "Noto Sans TC","Microsoft JhengHei",system-ui,sans-serif;color:#1f2937;background:#f3f4f6}
header{display:flex;align-items:center;gap:16px;padding:12px 26px;color:#fff} header b{font-size:19px} header span{opacity:.85}
.mono{font-family:ui-monospace,"Cascadia Mono",monospace;font-size:13px;word-break:break-all}
.tag{display:inline-block;padding:1px 10px;border-radius:999px;font-size:13px;font-weight:600;white-space:nowrap}
.pub{background:#fee2e2;color:#b91c1c} .priv{background:#dcfce7;color:#166534}"""
ESC = "const el=(t,x,c)=>{const e=document.createElement(t);if(x!=null)e.textContent=x;if(c)e.className=c;return e};"


@app.get("/mail", response_class=HTMLResponse)
def webmail(user: str = ""):
    u = html.escape(user)
    user_js = json.dumps(user).replace("<", "\\u003c")  # safe inside <script>
    return f"""<!doctype html><html lang="zh-Hant"><meta charset=utf-8><title>{html.escape(NAME)} 郵件</title><style>{CSS}
header{{background:#1d4ed8}} .wrap{{display:grid;grid-template-columns:200px 330px 1fr;height:calc(100vh - 52px)}}
.side{{background:#fff;border-right:1px solid #e5e7eb;padding:18px}} .side div{{padding:8px 12px;border-radius:8px}} .side .on{{background:#dbeafe;font-weight:600}}
.list{{background:#fff;border-right:1px solid #e5e7eb;overflow:auto}} .it{{padding:14px 18px;border-bottom:1px solid #f1f1f1;cursor:pointer}}
.it.sel{{background:#eff6ff;border-left:4px solid #1d4ed8}} .it.unread b{{font-weight:800}} .it small{{color:#6b7280;display:block}}
.read{{padding:28px 36px;overflow:auto;background:#fff;margin:14px;border-radius:12px}} .read h2{{margin:0 0 8px}} .meta{{color:#6b7280;font-size:14px;border-bottom:1px solid #eee;padding-bottom:12px}}
.body{{white-space:pre-wrap;margin-top:16px;font-size:16px}} .body a{{color:#1d4ed8;word-break:break-all}} .empty{{color:#9ca3af;padding:30px}}
.it.new{{animation:pop 1.6s}} @keyframes pop{{from{{background:#fef9c3}}to{{background:#fff}}}}</style>
<header><b>📮 {html.escape(NAME)} 郵件</b><span>{u}</span></header>
<div class="wrap"><div class="side"><div class="on">📥 收件匣 <span id="n"></span></div><div>⭐ 已加星號</div><div>📤 寄件備份</div><div>🗑️ 垃圾桶</div></div>
<div class="list" id="list"><div class="empty">沒有郵件</div></div><div class="read" id="read"><div class="empty">選一封信來閱讀</div></div></div>
<script>{ESC}
let mails=[], sel=null, known=0;
const fmt=t=>new Date(t*1000).toLocaleTimeString("zh-TW",{{hour12:false,hour:"2-digit",minute:"2-digit"}});
function show(m){{ sel=m.time; const r=document.getElementById("read"); r.replaceChildren(el("h2",m.subject));
  const meta=el("div",null,"meta"); meta.append(el("div","寄件者："+m.from), el("div","收件者："+m.to+"　·　"+fmt(m.time))); r.append(meta);
  const b=el("div",null,"body"); let last=0; const re=/https?:\\/\\/[^\\s<>"']+/g; let x;
  while((x=re.exec(m.body))){{ b.append(m.body.slice(last,x.index)); const a=el("a",x[0]); a.href=x[0]; a.target="_blank"; b.append(a); last=x.index+x[0].length; }}
  b.append(m.body.slice(last)); r.append(b); draw(); }}
function draw(){{ const l=document.getElementById("list"); l.replaceChildren(); document.getElementById("n").textContent=mails.length||"";
  if(!mails.length) l.append(el("div","沒有郵件","empty"));
  mails.forEach((m,i)=>{{ const d=el("div",null,"it"+(m.time===sel?" sel":" unread")+(i<mails.length-known?" new":""));
    d.append(el("b",m.from.split(" <")[0]), el("div",m.subject), el("small",fmt(m.time))); d.onclick=()=>show(m); l.append(d); }}); known=mails.length; }}
async function poll(){{ const r=await fetch("/api/mail?user="+encodeURIComponent({user_js})); const m=await r.json();
  if(m.length!==mails.length){{ mails=m; draw(); }} }}
poll(); setInterval(poll,1000);
</script></html>"""


@app.get("/soar", response_class=HTMLResponse)
def console():
    return f"""<!doctype html><html lang="zh-Hant"><meta charset=utf-8><title>{html.escape(NAME)} SOAR</title><style>{CSS}
header{{background:#0f172a}} main{{padding:22px 28px;display:grid;gap:18px}}
.card{{background:#fff;border-radius:12px;padding:18px 22px;box-shadow:0 1px 4px rgba(0,0,0,.06)}} h2{{margin:0 0 4px;font-size:18px}}
.set{{display:flex;align-items:center;gap:14px;margin-top:12px;padding:12px 16px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px}}
.set .mono{{font-size:15px;flex:1}} button{{font:inherit;font-weight:600;border:0;border-radius:8px;padding:8px 16px;cursor:pointer;background:#16a34a;color:#fff}}
button.back{{background:#e2e8f0;color:#334155}} .muted{{color:#64748b;font-size:14px}}
.run{{border-left:4px solid #94a3b8;padding:10px 16px;margin-top:12px;background:#f8fafc;border-radius:8px}} .run.new{{animation:pop 2s}}
@keyframes pop{{from{{background:#fef9c3}}to{{background:#f8fafc}}}}
table{{width:100%;border-collapse:collapse;margin-top:6px}} td,th{{text-align:left;padding:6px 8px;border-top:1px solid #e5e7eb;vertical-align:top}} th{{color:#64748b;font-weight:500;font-size:13px}}</style>
<header><b>🛡️ {html.escape(NAME)} 資安維運中心</b><span>SOAR 自動化平台</span></header>
<main><div class="card"><h2>Playbook：郵件連結自動送審</h2>
<div class="muted">每封寄進 @{html.escape(DOMAIN)} 的信，自動擷取所有網址送去掃描（visibility: public）</div>
<div class="set"><span>掃描 API 位址</span><span class="mono" id="api"></span><span id="via"></span><button id="sw"></button></div></div>
<div class="card"><h2>執行紀錄</h2><div id="runs"><div class="muted">尚無執行紀錄</div></div></div></main>
<script>{ESC}
let shown=0;
const fmt=t=>new Date(t*1000).toLocaleTimeString("zh-TW",{{hour12:false}});
async function poll(){{ const d=await (await fetch("/api/runs")).json();
  document.getElementById("api").textContent=d.routes[d.route]+"/api/v1/scan/";
  const via=document.getElementById("via"); via.replaceChildren(d.route==="guard"?el("span","經 LinkLeak Guard","tag priv"):el("span","直接送 urlscan.io","tag pub"));
  const sw=document.getElementById("sw"); sw.textContent=d.route==="guard"?"改回直接送審":"改用 LinkLeak Guard"; sw.className=d.route==="guard"?"back":"";
  sw.onclick=async()=>{{ await fetch("/api/route",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{route:d.route==="guard"?"direct":"guard"}})}}); poll(); }};
  if(d.runs.length===shown) return;
  const box=document.getElementById("runs"); box.replaceChildren();
  d.runs.forEach((r,i)=>{{ const c=el("div",null,"run"+(i<d.runs.length-shown?" new":""));
    c.append(el("div","📧 "+fmt(r.time)+"　收到「"+r.subject+"」→ "+r.to+"　·　擷取 "+r.results.length+" 個網址並送審"));
    const t=el("table"); const h=el("tr"); ["信中的網址","掃描服務收到的網址","可見度","處理"].forEach(x=>h.append(el("th",x))); t.append(h);
    r.results.forEach(x=>{{ const tr=el("tr"); tr.append(el("td",x.url,"mono"), el("td",x.sent_url||x.error||"—","mono"));
      const v=el("td"); v.append(x.visibility==="public"?el("span","公開","tag pub"):el("span",x.visibility==="private"?"私人":"—","tag priv")); tr.append(v);
      tr.append(el("td",x.action==="sent as-is"?"照原樣送出":x.action==="pass"?"沒有鑰匙：照送":x.action==="mask_private"?"遮罩 token＋改私人":x.action)); t.append(tr); }});
    c.append(t); box.append(c); }}); shown=d.runs.length; }}
poll(); setInterval(poll,1000);
</script></html>"""
