"""Simulated SOAR playbook: take the newest email, extract every URL, submit each one for a *public* scan.

  python demo_soar.py --via guard    # SOAR pointed at LinkLeak Guard (our company)
  python demo_soar.py --via direct   # misconfigured SOAR straight to the scanner (some other company)
"""
import argparse
import json
import os
import re

import httpx

URL_RE = re.compile(r"https?://[^\s<>\"']+")

ap = argparse.ArgumentParser()
ap.add_argument("--via", choices=["guard", "direct"], required=True)
ap.add_argument("--site", default=os.environ.get("TESTSITE_URL", "http://localhost:8001"))
ap.add_argument("--guard", default=os.environ.get("LLG_URL", "http://localhost:8000"))
ap.add_argument("--scanner", default=os.environ.get("LLG_SCAN_BASE", "http://localhost:8002"))
args = ap.parse_args()

mails = httpx.get(f"{args.site}/outbox").json()
if not mails:
    raise SystemExit("outbox empty: request a password reset on the test site first")
mail = mails[-1]
print(f"📧 {mail['subject']} → {mail['to']}")
target = args.guard if args.via == "guard" else args.scanner
key = os.environ.get("URLSCAN_API_KEY", "")
for url in URL_RE.findall(mail["body"]):
    r = httpx.post(f"{target}/api/v1/scan/", json={"url": url, "visibility": "public"},
                   headers={"API-Key": key} if key else {}, timeout=30)
    data = r.json()
    g = data.get("linkleakguard")
    verdict = f"{g['action']} ({'; '.join(g['reasons']) or 'no key found'})" if g else "sent as-is"
    print(f"  {r.status_code} {url}\n      → {verdict}, visibility={data.get('visibility', '—')}")
