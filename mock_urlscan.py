"""Offline stand-in for urlscan.io: the submit + search API subset LinkLeak Guard uses, plus a public search page.

Lets the demo show a leak without putting even fake tokens on the real public feed.
Run: uvicorn mock_urlscan:app --port 8002
"""
import html
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

from fastapi import Body, FastAPI, Query
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(title="mock urlscan")
SCANS = []  # ponytail: in-memory, resets on restart; it's a demo double


@app.post("/api/v1/scan/")
def submit(body: dict = Body(...)):
    url = body.get("url", "")
    if not url.startswith(("http://", "https://")):
        return JSONResponse({"message": "Missing or invalid URL", "status": 400}, status_code=400)
    vis = body.get("visibility", "public")  # urlscan's documented default
    scan = {"uuid": str(uuid.uuid4()), "url": url, "visibility": vis,
            "time": datetime.now(timezone.utc).isoformat(), "domain": urlsplit(url).hostname or ""}
    SCANS.append(scan)
    return {"message": "Submission successful", "uuid": scan["uuid"], "visibility": vis, "url": url,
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


@app.get("/", response_class=HTMLResponse)
def page(q: str = Query("")):
    rows = "".join(f"<tr><td>{html.escape(s['time'][11:19])}</td><td><a href='{html.escape(s['url'])}'>"
                   f"{html.escape(s['url'])}</a></td></tr>" for s in _public(q))
    return f"""<!doctype html><meta charset=utf-8><title>mock urlscan</title>
<style>body{{font-family:sans-serif;margin:2rem}}td{{padding:4px 10px;border-bottom:1px solid #ddd}}</style>
<h1>mock urlscan.io — 公開掃描紀錄</h1>
<form><input name=q value="{html.escape(q)}" placeholder="domain:localhost" size=40> <button>搜尋</button></form>
<table>{rows or '<tr><td>沒有公開紀錄</td></tr>'}</table>"""
