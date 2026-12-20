# LinkLeak Guard

Security tools send URLs to public scanning services such as urlscan.io. Some URLs are keys in themselves: password-reset links, document-share links, JWTs. LinkLeak Guard stops those keys from going public.

It is built for one customer, a company's security team, which both receives links (its SOAR submits employees' mail) and issues them (its own domains send reset and share links). The two modules cover the two ways its keys leak:

- **Module 1 · Submission gateway** (stops its own SOAR leaking keys): a proxy with the same API as urlscan (`POST /api/v1/scan/`). Before sending a URL, it checks whether the URL carries a key. If it does, the gateway forces a private scan and masks the token, or does not send the URL at all. URLs with no key are passed on unchanged, so the community's threat intelligence loses nothing.
- **Module 2 · Leak monitor** (catches its keys leaked by someone else's SOAR): polls public scan records for your own domain. When it finds a link your site issued, it asks your site's backend whether the token is still valid. It then raises an alert with a one-click revoke (or revokes automatically). It never opens the leaked link.
- **The two modules learn from each other**: once the site's backend confirms a token, the monitor records which parameter on which host carried it, and the gateway masks that parameter by rule from then on, without asking the LLM. This also catches keys the detector misses, such as a 6-character booking code (shown in the dashboard under 模組二教給模組一的鑰匙規則).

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
| `testsite.py` | DemoMart, a fake shop: login, password reset by email link, admin API to check / revoke tokens |
| `mock_urlscan.py` | Offline stand-in for urlscan (submit + search API and a public search page) |
| `corp.py` | A company's webmail and SOAR console: the playbook submits every URL in incoming mail for a public scan, straight to the scanner or through LinkLeak Guard (one switch) |
| `demo/` | Demo video recorder (`record_video.py`) and its frame page (`stage.html`) |
| `eval/` | Test dataset and evaluation script |

## Install

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env
# Generate the test shop's admin secret and put it in TESTSITE_ADMIN_KEY in .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

LLM layer (optional): `LLG_LLM=gemini` with a free key from [Google AI Studio](https://aistudio.google.com/apikey) in `GEMINI_API_KEY`, or `LLG_LLM=on` for Claude (`ant auth login` or `ANTHROPIC_API_KEY`). Gemini's free tier may use prompts to improve Google's products, so use it only with test data; a real deployment needs a paid tier, since the URLs it sees can hold live tokens. Without credentials, `LLG_LLM=off` still runs. URLs the rules are unsure about are then treated as containing a key (fail closed).

## Demo (about 3 minutes)

```bash
./run_demo.sh        # mock urlscan :8002, shop :8001, Corp mail + SOAR :8003, Partner mail + SOAR :8004, gateway + dashboard :8000
```

1. **Without protection**: on the shop (http://localhost:8001) choose 登入 → 忘記密碼 and enter `alice@corp.example`. The reset email lands in alice's webmail (http://localhost:8003/mail?user=alice@corp.example). The company's SOAR (http://localhost:8003/soar) has already submitted both links in it for a *public* scan. Search the scanner (http://localhost:8002/?q=domain:localhost) and the reset link is there: open it, set a new password, and log in as alice.
2. **Module 1 · gateway**: in the SOAR console click **改用 LinkLeak Guard**, then request a reset for `bob@corp.example`. The console shows the reset link sent as `token=REDACTED` with a private scan, while the shop home page link still goes out public. The public search has no new reset link.
3. **Module 2 · monitor**: request a reset for `carol@partner.example`. Her company (http://localhost:8004/soar) has no gateway, so her link is scanned publicly. Within seconds the dashboard (http://localhost:8000) shows the alert with the token still valid (alice's link from step 1 shows up too, as already used). Click **一鍵作廢 token** and the link answers that it was revoked.

The demo runs entirely offline. To use the real urlscan.io, set `LLG_SCAN_BASE=https://urlscan.io` and `URLSCAN_API_KEY`. Submit only fake tokens, and ask urlscan to delete the scans afterwards.

## Demo video

```bash
.venv/bin/pip install playwright   # once; it drives the Chrome already installed, no browser download
.venv/bin/python demo/record_video.py   # -> demo/demo.mp4 (needs ffmpeg and Chrome; stop run_demo.sh first)
```

The script starts its own copy of every service and plays the three steps above in Chrome while recording at 1080p. Every click, keystroke and result in the video really happens; `demo/stage.html` only frames the browser with a flow diagram, the current step and captions.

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
- Demo stand-ins are not production code: the webmail has no login, the SOAR console's switch has no access control, and the shop keeps accounts in memory (passwords hashed with PBKDF2).

## Limits

- The monitor can only see services with public search (mainly urlscan) and is subject to their rate limits. Short token lifetimes still matter.
- Not done: asking the scanner to delete records automatically, multi-tenant setup for MSSPs, and storing tokens anywhere but in memory (the test shop and mock lose their data on restart).

## Tests

```bash
.venv/bin/python -m pytest -q
```
