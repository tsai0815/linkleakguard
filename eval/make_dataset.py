"""Build eval/dataset.csv: labelled URLs (1 = carries a key, 0 = normal). Seeded, so rebuilds are identical.

Two parts: templated URLs (several hundred of each class) and a hand-written list of hard cases
(realistic look-alikes) that the templates do not cover. Report metrics for both parts separately.
"""
import base64
import csv
import json
import random
import string
from pathlib import Path

rng = random.Random(115)


def tok(n=32, alphabet=string.ascii_letters + string.digits + "-_"):
    return "".join(rng.choice(alphabet) for _ in range(n))


def hexs(n):
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def jwt():
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b({'alg': 'HS256', 'typ': 'JWT'})}.{b({'sub': rng.randint(1, 10**6), 'exp': 1798000000})}.{tok(43)}"


SHOPS = ["shop.example", "store.example.com", "accounts.myshop.tw", "id.saas-app.io", "bank.example.org",
         "app.booking-demo.com", "portal.hr-system.net", "login.edu-example.edu"]
WORDS = ["news", "blog", "products", "about", "help", "docs", "pricing", "careers", "events", "search"]

POSITIVE_TEMPLATES = [
    lambda: f"https://{rng.choice(SHOPS)}/reset-password?token={tok(rng.choice([24, 32, 43]))}",
    lambda: f"https://{rng.choice(SHOPS)}/password/reset/{tok(40)}",
    lambda: f"https://{rng.choice(SHOPS)}/auth/magic-link?code={tok(20)}&email=user{rng.randint(1, 999)}%40corp.example",
    lambda: f"https://{rng.choice(SHOPS)}/verify-email?t={hexs(32)}",
    lambda: f"https://{rng.choice(SHOPS)}/api/download?file=report.pdf&sig={tok(44)}&expires=1798000000",
    lambda: f"https://{rng.choice(SHOPS)}/app#access_token={tok(48)}&token_type=bearer",
    lambda: f"https://{rng.choice(SHOPS)}/sso/callback?jwt={jwt()}",
    lambda: f"https://{rng.choice(SHOPS)}/invite/{tok(22)}",
    lambda: f"https://{rng.choice(SHOPS)}/unsubscribe?u={rng.randint(1000, 99999)}&key={hexs(24)}",
    lambda: f"https://{rng.choice(SHOPS)}/booking/lookup?ref={tok(10, string.ascii_uppercase + string.digits)}&session={tok(32)}",
    lambda: f"https://docs.google.com/document/d/{tok(44)}/edit?usp=sharing",
    lambda: f"https://docs.google.com/spreadsheets/d/{tok(44)}/edit#gid=0",
    lambda: f"https://drive.google.com/file/d/{tok(33)}/view?usp=sharing",
    lambda: f"https://www.dropbox.com/s/{tok(15, string.ascii_lowercase + string.digits)}/contract.pdf?dl=0",
    lambda: f"https://www.dropbox.com/scl/fi/{tok(25, string.ascii_lowercase + string.digits)}/plan.xlsx?rlkey={tok(25, string.ascii_lowercase + string.digits)}&dl=0",
    lambda: f"https://us02web.zoom.us/j/{rng.randint(10**9, 10**10)}?pwd={tok(32)}",
    lambda: f"https://bucket-{hexs(6)}.s3.amazonaws.com/invoice.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=FAKEID{tok(16, string.ascii_uppercase + string.digits)}%2F20261220%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature={hexs(64)}",
    lambda: f"https://acct{hexs(4)}.blob.core.windows.net/files/id.png?sv=2024-01-01&se=2026-12-31&sp=r&sig={tok(43)}%3D",
    lambda: f"https://{rng.choice(SHOPS)}/login?auth_token={jwt()}",
    lambda: f"https://{rng.choice(SHOPS)}/orders/view?order={rng.randint(10**5, 10**6)}&access_key={tok(28)}",
]

NEGATIVE_TEMPLATES = [
    lambda: f"https://{rng.choice(SHOPS)}/{rng.choice(WORDS)}",
    lambda: f"https://{rng.choice(SHOPS)}/{rng.choice(WORDS)}/{rng.choice(WORDS)}-{rng.randint(2019, 2026)}",
    lambda: f"https://{rng.choice(SHOPS)}/products/{rng.randint(1000, 99999)}?utm_source=newsletter&utm_medium=email&utm_campaign=xmas{rng.randint(1, 9)}",
    lambda: f"https://www.google.com/search?q={rng.choice(WORDS)}+{rng.choice(WORDS)}",
    lambda: f"https://www.youtube.com/watch?v={tok(11)}",
    lambda: f"https://github.com/{rng.choice(['torvalds', 'python', 'fastapi'])}/{rng.choice(['linux', 'cpython', 'fastapi'])}/commit/{hexs(40)}",
    lambda: f"https://cdn.{rng.choice(SHOPS)}/static/js/main.{hexs(8)}.js",
    lambda: f"https://{rng.choice(SHOPS)}/assets/app-{hexs(20)}.css",
    lambda: f"https://www.amazon.com/dp/B0{tok(8, string.ascii_uppercase + string.digits)}",
    lambda: f"https://news.example.com/article/{rng.randint(10**6, 10**7)}/{rng.choice(WORDS)}-story",
    lambda: f"https://{rng.choice(SHOPS)}/page?id={rng.randint(1, 5000)}&lang=zh-TW",
    lambda: f"https://www.example.com/?gclid={tok(40)}",
    lambda: f"https://shop.example/?fbclid=IwAR{tok(56)}",
    lambda: f"https://en.wikipedia.org/wiki/{rng.choice(['Capability-based_security', 'URL', 'Phishing', 'JSON_Web_Token'])}",
    lambda: f"https://{rng.choice(SHOPS)}/login",
    lambda: f"https://{rng.choice(SHOPS)}/forgot-password",
    lambda: f"https://stackoverflow.com/questions/{rng.randint(10**6, 8 * 10**7)}/{rng.choice(WORDS)}",
    lambda: f"https://maps.google.com/?q={rng.uniform(22, 25):.5f},{rng.uniform(120, 122):.5f}",
    lambda: f"https://phish-{tok(6, string.ascii_lowercase)}.example.net/secure/login.php?country=TW",
    lambda: f"https://{rng.choice(SHOPS)}/events/{rng.randint(1, 300)}?code=XMAS",
]

# Hand-written hard cases: realistic URLs whose label the templates would not teach.
HARD = [
    (1, "https://na3.docusign.net/Signing/EmailStart.aspx?a=6c1e3f2a-8b7d-4e21-9c4f-0d2b7a9e1f33&acct=4a8c2e1f-73b9-4d06-a5e2-9f1b3c7d8e20&er=2b9d7f41-0c6e-4a83-b1d5-7e3f9a2c4b68"),
    (1, "https://1drv.ms/w/s!AqK3xZ9pL2mNgQd7R5tYbU8vW1c?e=Hf3kLm"),
    (1, "https://company.sharepoint.com/:x:/s/finance/EaB3cD4eF5gH6iJ7kL8mN9oBpQ1rS2tU3vW4xY5zA6bC7d?e=Q8rT2y"),
    (1, "https://we.tl/t-Ab3Cd5Ef7G"),
    (1, "https://calendly.com/reschedulings/7f3e2c1a-9b8d-4e6f-a5c4-3b2a1f0e9d8c"),
    (1, "https://pay.example.com/invoice/i_8KfN2xQ7vRtZp4LmW9sY3c"),
    (1, "https://forms.office.com/r/aB3dE5fG7h?origin=lprLink&token=Zk81mQpL0x"),
    (1, "https://app.example.io/share/notebook?shareKey=sk_demo_9f8e7d6c5b4a3f2e1d0c"),
    (1, "https://tickets.example-air.com/manage?pnr=K7XQ2M&lastName=Chen"),
    (1, "https://example.zoom.us/rec/share/Zx81LmQp-7Hf3kTn2Rw_YbV9cU4sA1eG"),
    (0, "https://urlscan.io/result/0f3c8a2e-7b1d-4e9f-a6c5-2d4b8e1f3a7c/"),
    (0, "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js?v=8f3a9c2e71b4d6a0"),
    (0, "https://www.figma.com/community/file/1234567890123456789/design-system"),
    (0, "https://registry.npmjs.org/react/-/react-18.2.0.tgz#sha512=AbCd1234EfGh5678"),
    (0, "https://www.reddit.com/r/netsec/comments/1h8x2kq/leakylinks_paper/"),
    (0, "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT?si=8f3a9c2e71b44d6a"),
    (0, "https://twitter.com/i/status/1869012345678901234"),
    (0, "https://example.com/reset-password"),
    (0, "https://support.example.com/kb/article/how-to-reset-your-password"),
    (0, "https://ipfs.io/ipfs/QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o"),
]


def main():
    seen, rows = set(), []
    for label, templates in ((1, POSITIVE_TEMPLATES), (0, NEGATIVE_TEMPLATES)):
        while sum(1 for r in rows if r[0] == label) < 300:
            url = rng.choice(templates)()
            if url not in seen:
                seen.add(url)
                rows.append((label, "template", url))
    rows += [(label, "hard", url) for label, url in HARD]
    out = Path(__file__).with_name("dataset.csv")
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["label", "set", "url"])
        w.writerows(rows)
    print(f"wrote {len(rows)} rows to {out}")


if __name__ == "__main__":
    main()
