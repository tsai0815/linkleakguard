"""Submission gateway: urlscan-compatible POST /api/v1/scan/ that strips keys before they reach a public feed.

Run: uvicorn llg.gateway:app --port 8000
"""
import json
import os
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import httpx
from fastapi import Body, FastAPI, Header
from fastapi.responses import HTMLResponse, JSONResponse

from . import monitor
from .detector import SAFE, SENSITIVE, UNCERTAIN, Verdict, classify, mask, rule_check

POLICIES = {"private", "mask", "mask_private", "block"}


class DB:
    """SQLite audit log + alerts. ponytail: one global lock, fine for a single gateway process."""

    def __init__(self, path):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.monitor_status = "not run yet"
        with self.lock, self.conn:
            self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, time REAL, url TEXT, sent_url TEXT,
              requested TEXT, sent TEXT, action TEXT, label TEXT, decided_by TEXT, reasons TEXT,
              latency_ms REAL, upstream_status INTEGER, upstream_uuid TEXT);
            CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, detected_at REAL, scan_id TEXT, scan_time TEXT,
              masked_url TEXT, token TEXT, account TEXT, state TEXT, reasons TEXT, source TEXT, revoked_at REAL);
            CREATE TABLE IF NOT EXISTS seen(scan_id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS learned(host TEXT, param TEXT, learned_at REAL, PRIMARY KEY(host, param));""")

    def q(self, sql, args=()):
        with self.lock, self.conn:
            cur = self.conn.execute(sql, args)
            return [dict(r) for r in cur.fetchall()], cur.lastrowid

    def add_audit(self, **row):
        self.q(f"INSERT INTO audit({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))

    def seen(self, scan_id):
        rows, _ = self.q("SELECT 1 FROM seen WHERE scan_id=?", (scan_id,))
        if not rows:
            self.q("INSERT INTO seen VALUES(?)", (scan_id,))
        return bool(rows)

    def add_alert(self, **row):
        row["detected_at"] = time.time()
        return self.q(f"INSERT INTO alerts({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))[1]

    def get_alert(self, alert_id):
        rows, _ = self.q("SELECT * FROM alerts WHERE id=?", (alert_id,))
        return rows[0] if rows else None

    def learn(self, host, param):
        """A (host, query parameter) the issuing site confirmed carries a key."""
        self.q("INSERT OR IGNORE INTO learned VALUES(?, ?, ?)", (host.lower(), param, time.time()))

    def learned_params(self, host):
        return {r["param"] for r in self.q("SELECT param FROM learned WHERE host=?", (host,))[0]}

    def mark_revoked(self, alert_id):
        self.q("UPDATE alerts SET state='revoked', token=NULL, revoked_at=? WHERE id=?", (time.time(), alert_id))


db = DB(os.environ.get("LLG_DB", str(Path(__file__).resolve().parent.parent / "llg.db")))


@asynccontextmanager
async def lifespan(app):
    stop = threading.Event()
    if os.environ.get("LLG_MONITOR_DOMAINS"):
        threading.Thread(target=monitor.loop_forever, args=(db, stop), daemon=True).start()
    yield
    stop.set()


app = FastAPI(title="LinkLeak Guard", lifespan=lifespan)


def _host_in(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def learned_check(url: str):
    """Keys the leak monitor confirmed with the issuing site: masked by rule, no LLM call."""
    parts = urlsplit(url)
    known = db.learned_params((parts.hostname or "").lower())
    hits = [(n, val) for n, val in parse_qsl(parts.query, keep_blank_values=True) if n in known and val]
    if not hits:
        return None
    v = rule_check(url)  # keep whatever else the rules found
    return Verdict(SENSITIVE, [f"site-confirmed key '{n}'" for n, _ in hits] + v.reasons,
                   list(dict.fromkeys([val for _, val in hits] + v.secrets)), by="monitor")


def decide(url: str, requested: str):
    """Returns (action, url_to_send, visibility_to_send, verdict)."""
    host = (urlsplit(url).hostname or "").lower()
    nosend = [d.strip().lower() for d in os.environ.get("LLG_NOSEND_DOMAINS", "").split(",") if d.strip()]
    v = learned_check(url) or classify(url)
    if _host_in(host, nosend):
        return "block", None, None, v
    if v.label == SAFE:
        return "pass", url, requested, v
    # SENSITIVE, or UNCERTAIN with no LLM answer: fail closed.
    policy = os.environ.get("LLG_POLICY", "mask_private")
    policy = policy if policy in POLICIES else "mask_private"
    if policy == "block":
        return "block", None, None, v
    sent_url = mask(url, v.secrets) if policy.startswith("mask") else url
    sent_vis = requested if policy == "mask" else "private"
    return policy, sent_url, sent_vis, v


@app.post("/api/v1/scan/")
def submit(body: dict = Body(...), api_key: str = Header("", alias="API-Key")):
    t0 = time.perf_counter()
    url = str(body.get("url", "")).strip()
    if not url.startswith(("http://", "https://")):
        return JSONResponse({"message": "Missing or invalid URL", "status": 400}, status_code=400)
    requested = body.get("visibility") or os.environ.get("LLG_DEFAULT_VISIBILITY", "public")
    action, sent_url, sent_vis, v = decide(url, requested)
    latency = (time.perf_counter() - t0) * 1000
    audit = dict(time=time.time(), url=mask(url, v.secrets), sent_url=sent_url and mask(sent_url, v.secrets),
                 requested=requested, sent=sent_vis, action=action,
                 label="uncertain→fail-closed" if v.label == UNCERTAIN else v.label, decided_by=v.by,
                 reasons=json.dumps(v.reasons, ensure_ascii=False), latency_ms=round(latency, 2))
    llg = {"action": action, "label": audit["label"], "reasons": v.reasons, "visibility": sent_vis}

    if action == "block":
        db.add_audit(**audit, upstream_status=None, upstream_uuid=None)
        return JSONResponse({"message": "Blocked by LinkLeak Guard policy", "status": 400, "linkleakguard": llg},
                            status_code=400)

    upstream = os.environ.get("LLG_SCAN_BASE", "https://urlscan.io").rstrip("/")
    key = api_key or os.environ.get("URLSCAN_API_KEY", "")
    try:
        r = httpx.post(f"{upstream}/api/v1/scan/", json={**body, "url": sent_url, "visibility": sent_vis},
                       headers={"API-Key": key} if key else {}, timeout=30)
        data, status = r.json(), r.status_code
    except (httpx.HTTPError, ValueError) as e:
        data, status = {"message": f"upstream error: {type(e).__name__}", "status": 502}, 502
    db.add_audit(**audit, upstream_status=status, upstream_uuid=data.get("uuid"))
    return JSONResponse({**data, "linkleakguard": llg}, status_code=status)


@app.get("/api/audit")
def audit_log(limit: int = 200):
    return db.q("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))[0]


@app.get("/api/alerts")
def alerts(limit: int = 200):
    rows = db.q("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))[0]
    for r in rows:
        r["revocable"] = bool(r.pop("token"))  # the token itself never leaves the gateway
    return rows


@app.get("/api/learned")
def learned():
    return db.q("SELECT * FROM learned ORDER BY learned_at DESC")[0]


@app.get("/api/stats")
def stats():
    rows = db.q("SELECT action, COUNT(*) n, AVG(latency_ms) ms FROM audit GROUP BY action")[0]
    return {"by_action": rows, "monitor": db.monitor_status,
            "monitor_domains": os.environ.get("LLG_MONITOR_DOMAINS", ""),
            "policy": os.environ.get("LLG_POLICY", "mask_private")}


@app.post("/api/monitor/run")
def monitor_run():
    try:
        n = monitor.poll(db)
        db.monitor_status = f"ok {time.strftime('%H:%M:%S')} (manual, {n} new)"
        return {"new_alerts": n}
    except Exception as e:
        return JSONResponse({"error": f"{type(e).__name__}: {e}"}, status_code=502)


@app.post("/api/alerts/{alert_id}/revoke")
def revoke(alert_id: int):
    try:
        return monitor.revoke(db, alert_id)
    except httpx.HTTPError as e:
        return JSONResponse({"error": f"{type(e).__name__}: {e}"}, status_code=502)


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return (Path(__file__).parent / "dashboard.html").read_text(encoding="utf-8")
