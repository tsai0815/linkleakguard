# LinkLeak Guard

Security tools send URLs to public scanning services such as urlscan.io. Some URLs are keys in themselves: password-reset links, document-share links, JWTs. LinkLeak Guard stops those keys from going public.

- **Module 1 · Submission gateway**: a proxy with the same API as urlscan (`POST /api/v1/scan/`). Before sending a URL, it checks whether the URL carries a key. If it does, the gateway forces a private scan and masks the token, or does not send the URL at all. URLs with no key are passed on unchanged, so the community's threat intelligence loses nothing.
- **Module 2 · Leak monitor**: polls public scan records for your own domain. When it finds a link your site issued, it asks your site's backend whether the token is still valid. It then raises an alert with a one-click revoke (or revokes automatically). It never opens the leaked link.

Background and motivation: [`ref/`](ref/) (the product proposal); LeakyLinks, IEEE S&P 2026.

## Architecture

```
SOAR / mail gateway ──POST /api/v1/scan/──▶ LinkLeak Guard :8000 ──▶ urlscan.io (or mock :8002)
                                             │ 1 rules (param names, JWT, entropy, known share paths)
                                             │ 2 LLM (only for URLs the rules are unsure about)
                                             │ 3 policy: pass / private / mask / block → audit log (SQLite, masked)
                                             │
                                 leak monitor ┘──every N s: search domain:<ours> on the scanner
                                             └──found a key → test shop :8001 /api/tokens/check → alert → revoke
```

| File | Role |
| --- | --- |
| `llg/detector.py` | Rule layer, LLM layer (Gemini or Claude), masking |
| `llg/gateway.py` | FastAPI gateway, policy, audit log, dashboard API |
| `llg/monitor.py` | Leak monitor (polling, dedup, check, revoke) |
| `llg/dashboard.html` | Dashboard |
| `testsite.py` | Test shop: sends fake reset links, admin API to check / revoke tokens |
| `mock_urlscan.py` | Offline stand-in for urlscan (submit + search API and a public search page) |
| `demo_soar.py` | Simulated SOAR: pulls every URL from the latest email and submits it for a public scan |
| `eval/` | Test dataset and evaluation script |

## Install

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env
# Generate the test shop's admin secret and put it in TESTSITE_ADMIN_KEY in .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

LLM layer (optional): `LLG_LLM=gemini` with a free key from [Google AI Studio](https://aistudio.google.com/apikey) in `GEMINI_API_KEY`, or `LLG_LLM=on` for Claude (`ant auth login` or `ANTHROPIC_API_KEY`). Gemini's free tier may use prompts to improve Google's products, so use it only with test data; a real deployment needs a paid tier, since the URLs it sees can hold live tokens. Without credentials, `LLG_LLM=off` still runs. URLs the rules are unsure about are then treated as containing a key (fail closed).

## Demo (about 2 minutes)

```bash
./run_demo.sh        # starts mock urlscan :8002, test shop :8001, gateway + dashboard :8000
```

1. Open http://localhost:8001 and request a password reset for any email address. The shop "sends" a reset email.
2. **Without LinkLeak Guard**: `python demo_soar.py --via direct`. Search http://localhost:8002/?q=domain:localhost and the reset link is on the public record. Clicking it lets anyone change the password.
3. Request another reset. **With LinkLeak Guard**: `python demo_soar.py --via guard`. The dashboard shows "key found, masked + private", and the public search no longer finds the new link. The shop home-page link in the same email has no key, so it still goes out as a public scan.
4. **Leak monitor**: the link from step 2 is the "leaked by another company's tool" case. Within 10 seconds the monitor finds it, and the dashboard alerts with the token still valid. Click **一鍵作廢 token** (revoke), and the link answers "連結已失效" (link expired).

The demo runs entirely offline. To use the real urlscan.io, set `LLG_SCAN_BASE=https://urlscan.io` and `URLSCAN_API_KEY`. Submit only fake tokens, and ask urlscan to delete the scans afterwards.

## Evaluation

```bash
python eval/make_dataset.py      # rebuilds eval/dataset.csv (fixed seed)
python eval/evaluate.py          # rules only; uncertain counts as blocked
python eval/evaluate.py --llm    # uncertain URLs go to the LLM set by LLG_LLM (Gemini free tier is enough)
```

Rules only (2026-12-20, 620 URLs):

| Set | Recall | False-block rate | Rule coverage | Rule latency (median) |
| --- | --- | --- | --- | --- |
| Templated (300 + 300) | 100% | 5.3% | 97.3% | < 0.1 ms |
| Hand-written hard cases (10 + 10) | 90% | 40% | 60% | < 0.1 ms |

- Every false block is a URL the rules marked "uncertain" (git commits, UUIDs, IPFS hashes, Spotify IDs). With `--llm` those go to the LLM. Without it they are treated as containing a key, which costs some threat intelligence but leaks nothing.
- The one miss is a booking link (`pnr=K7XQ2M&lastName=Chen`): a short code plus a name, with no random string, so the rules cannot see it.
- **Caveat**: the templates and the rules come from the same people's assumptions, so the templated-set numbers are optimistic. The hard-case set is closer to real conditions, and a larger real-world sample is the next step.

## Security design

- The audit log and the dashboard store only masked URLs. A leaked token is kept only until it is revoked, then wiped. The dashboard API never returns a token.
- The dashboard builds every cell with `textContent`, so a malicious URL cannot inject script.
- The test shop's admin API needs `X-Admin-Key`, compared in constant time. With no secret configured, it refuses every request.
- The LLM layer fails closed: on an error, a refusal or unparseable output, the URL is treated as containing a key.
- API keys come only from environment variables or `.env`, and `.env` is in `.gitignore`.
- Every service binds to 127.0.0.1. A real deployment needs authentication in front of the dashboard and the `/api/*` endpoints.

## Limits

- The monitor can only see services with public search (mainly urlscan) and is subject to their rate limits. Short token lifetimes still matter.
- Not done: asking the scanner to delete records automatically, multi-tenant setup for MSSPs, and storing tokens anywhere but in memory (the test shop and mock lose their data on restart).

## Tests

```bash
.venv/bin/python -m pytest -q
```
