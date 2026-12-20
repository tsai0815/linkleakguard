"""Leak monitor: poll public scan records for our own domains, find live tokens, alert / revoke."""
import json
import os
import time
from urllib.parse import parse_qsl, urlsplit

import httpx

from .detector import SAFE, classify, mask


def _env(name, default=""):
    return os.environ.get(name, default)


def site_call(action: str, token: str) -> dict:
    """Ask our own site about a token: action is 'check' or 'revoke'. Never opens the leaked link itself."""
    r = httpx.post(f"{_env('LLG_SITE_API').rstrip('/')}/api/tokens/{action}", json={"token": token},
                   headers={"X-Admin-Key": _env("TESTSITE_ADMIN_KEY")}, timeout=10)
    r.raise_for_status()
    return r.json()


def poll(db) -> int:
    """One monitoring pass. Returns the number of new alerts."""
    base = _env("LLG_SCAN_BASE", "https://urlscan.io").rstrip("/")
    headers = {"API-Key": _env("URLSCAN_API_KEY")} if _env("URLSCAN_API_KEY") else {}
    new_alerts = 0
    for domain in filter(None, (d.strip() for d in _env("LLG_MONITOR_DOMAINS").split(","))):
        r = httpx.get(f"{base}/api/v1/search/", params={"q": f"domain:{domain}", "size": 100},
                      headers=headers, timeout=20)
        r.raise_for_status()
        for res in r.json().get("results", []):
            task = res.get("task", {})
            scan_id = res.get("_id") or task.get("uuid")
            url = task.get("url") or res.get("page", {}).get("url", "")
            if not scan_id or not url or db.seen(scan_id):
                continue
            v = classify(url)
            parts = urlsplit(url)
            params = parse_qsl(parts.query, keep_blank_values=True)
            # Our own domain: the site's backend is ground truth, so also ask about the values the rules let pass
            # (a 6-character booking code looks like nothing to a detector).
            # ponytail: one check call per query value; batch the site API if a domain has long query strings.
            candidates = list(dict.fromkeys(v.secrets + [val for _, val in params if val]))
            token, state, account = None, "unchecked", None
            if _env("LLG_SITE_API"):
                state = "not-ours"
                for s in candidates:
                    info = site_call("check", s)
                    if info["state"] != "unknown":
                        token, state, account = s, info["state"], info["account"]
                        # Confirmed key: teach the gateway (module 1) to mask this parameter on this host by rule.
                        for name, val in params:
                            if val == s:
                                db.learn(parts.hostname or "", name)
                        break
            if v.label == SAFE and not token:
                continue
            secrets = v.secrets + [token] if token else v.secrets
            alert_id = db.add_alert(scan_id=scan_id, scan_time=task.get("time", ""), masked_url=mask(url, secrets),
                                    token=token if state == "valid" else None, account=account, state=state,
                                    reasons=json.dumps(v.reasons, ensure_ascii=False), source=base)
            new_alerts += 1
            if state == "valid" and _env("LLG_AUTO_REVOKE") == "1":
                revoke(db, alert_id)
    return new_alerts


def revoke(db, alert_id: int) -> dict:
    alert = db.get_alert(alert_id)
    if not alert or not alert["token"]:
        return {"error": "nothing to revoke"}
    result = site_call("revoke", alert["token"])
    db.mark_revoked(alert_id)  # also wipes the stored token
    return result


def loop_forever(db, stop):
    """Background thread: poll now, then every LLG_MONITOR_INTERVAL seconds until stop is set."""
    interval = int(_env("LLG_MONITOR_INTERVAL", "900"))
    while not stop.is_set():
        try:
            poll(db)
            db.monitor_status = f"ok {time.strftime('%H:%M:%S')}"
        except Exception as e:
            db.monitor_status = f"error {time.strftime('%H:%M:%S')}: {type(e).__name__}: {e}"
        stop.wait(interval)
