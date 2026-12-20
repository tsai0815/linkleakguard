"""Record the demo video: start the offline demo, drive the real apps in Chrome, screen-record at 1080p.

  pip install playwright            # once; drives the Chrome already installed, no browser download
  python demo/record_video.py       # -> demo/demo.mp4 (needs ffmpeg)

Every click, keystroke and result in the video really happens: the apps run as separate servers and are
used in the browser. demo/stage.html only frames them with a flow diagram, the current step and captions.
"""
import asyncio
import base64
import os
import queue
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
from playwright.async_api import async_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "demo" / "demo.mp4"
CHROME = os.environ.get("CHROME") or shutil.which("google-chrome") or shutil.which("chromium") or ""
FPS = 30

# Chrome sends *.localhost to this machine, so the apps get readable names in the address bar.
SHOP, SCAN, GUARD = "http://demomart.localhost:8001", "http://urlscan.localhost:8002", "http://guard.localhost:8000/"
MAIL, SOC_A, SOC_B = "http://mail.corp.localhost:8003/mail?user=", "http://soc.corp.localhost:8003/soar", "http://soc.partner.localhost:8004/soar"
TMP = Path(tempfile.mkdtemp(prefix="llg-video-"))
ENV = {**os.environ, "TESTSITE_ADMIN_KEY": secrets.token_urlsafe(24), "TESTSITE_PUBLIC_URL": SHOP,
       "LLG_DB": str(TMP / "llg.db"), "LLG_SCAN_BASE": "http://localhost:8002", "LLG_LLM": "off",
       "LLG_MONITOR_DOMAINS": "demomart.localhost", "LLG_MONITOR_INTERVAL": "2",
       "LLG_SITE_API": "http://localhost:8001", "LLG_POLICY": "mask_private", "SHOP_API": "http://localhost:8001"}
PROCS = []


def serve(module, port, **env):
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", port)) == 0:
            raise SystemExit(f"port {port} is busy: stop run_demo.sh first")
    PROCS.append(subprocess.Popen([sys.executable, "-m", "uvicorn", module, "--host", "127.0.0.1", "--port", str(port),
                                   "--log-level", "warning"], cwd=ROOT, env={**ENV, **env}))
    for _ in range(100):
        try:
            httpx.get(f"http://127.0.0.1:{port}/docs", timeout=1)
            return
        except httpx.HTTPError:
            time.sleep(0.1)
    raise SystemExit(f"{module} did not start")


class Recorder:
    """Chrome screencast frames -> constant 30 fps H.264, repeating the last frame while the screen is still."""

    def __init__(self, out):
        self.ff = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "image2pipe", "-c:v", "mjpeg",
                                    "-framerate", str(FPS), "-i", "-", "-c:v", "libx264", "-preset", "veryfast",
                                    "-crf", "18", "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out)],
                                   stdin=subprocess.PIPE)
        self.q, self.t0, self.n, self.last = queue.Queue(), None, 0, None
        self.th = threading.Thread(target=self._write)
        self.th.start()

    def frame(self, jpeg):
        self.q.put((jpeg, time.monotonic()))

    def _fill(self, t):
        while self.last is not None and self.n < int((t - self.t0) * FPS):
            self.ff.stdin.write(self.last)
            self.n += 1

    def _write(self):
        while True:
            jpeg, t = self.q.get()
            if jpeg is None:  # stop marker: its time, not the encoder's, ends the video
                self._fill(t)
                break
            self.t0 = self.t0 or t
            self._fill(t)
            self.last = jpeg
        self.ff.stdin.close()

    def close(self):
        self.q.put((None, time.monotonic() + 0.5))
        self.th.join()
        self.ff.wait()


class Stage:
    def __init__(self, page):
        self.p = page
        self.app = page.frame_locator("#app")

    async def js(self, fn, *args):
        return await self.p.evaluate(f"(a) => {fn}(...a)", list(args))

    async def wait(self, s):
        await self.p.wait_for_timeout(int(s * 1000))

    async def say(self, text, hold=0):
        await self.js("caption", text)
        await self.wait(hold)

    async def open(self, url, who):
        await self.js("actor", who)
        await self.js("load", url)
        await self.wait(0.6)

    async def point(self, loc):
        b = await loc.bounding_box()
        await self.js("cursor", b["x"] + b["width"] / 2, b["y"] + b["height"] / 2)
        await self.wait(0.8)
        return b

    async def click(self, loc, nav=False, after=1.0):
        await self.point(loc)
        await self.js("click")
        if nav:
            await self.js("hl", None)
            async with self.p.frame(name="app").expect_navigation():
                await loc.click()
            await self.js("setUrl", self.p.frame(name="app").url)
        else:
            await loc.click()
        await self.wait(after)

    async def type(self, loc, text):
        await self.click(loc, after=0.2)
        await loc.press_sequentially(text, delay=60)
        await self.wait(0.4)

    async def highlight(self, loc):
        await self.js("hl", await loc.bounding_box())


async def run(st: Stage):
    app = st.app
    await st.wait(6)  # intro card, put up before recording started

    # ── Scenario 1: no protection ─────────────────────────────────────────────
    await st.js("card", "情境一：沒有任何防護", ["公司的 SOAR 把信裡的連結直接公開送去 urlscan 掃描"], "#f87171")
    await st.js("scene", {"pill": "情境一：沒有防護", "color": "#f87171", "title": "情境一：沒有防護",
                          "ghost": ["G", "N"], "hide": ["e3g1", "e3g2", "e6", "e7"],
                          "labels": {"U": ["使用者", "alice"], "M": ["Corp 公司", "信箱＋SOAR"]},
                          "steps": ["alice 忘記密碼，申請重設", "重設信寄到公司信箱", "SOAR 自動把連結公開送審",
                                    "攻擊者搜尋公開紀錄", "攻擊者用連結改密碼、登入"]})
    await st.open(SHOP + "/", "👩 alice 的瀏覽器")
    await st.wait(2.5)
    await st.js("hideCard")

    await st.js("step", 0); await st.js("focus", ["U", "S"]); await st.js("flow", ["e1"], "info")
    await st.say("alice 想登入 DemoMart 購物，卻忘了密碼", 1.5)
    await st.click(app.locator("header a.btn"), nav=True)
    await st.click(app.locator("#forgot"), nav=True)
    await st.say("她在「忘記密碼」頁輸入公司信箱")
    await st.type(app.locator("input[name=email]"), "alice@corp.example")
    await st.click(app.locator("form button"), nav=True, after=2)

    await st.js("step", 1); await st.js("focus", ["S", "M"]); await st.js("flow", ["e2"], "info")
    await st.open(MAIL + "alice@corp.example", "👩 alice 的公司信箱")
    await st.say("重設信寄到 alice 的公司信箱", 1)
    await st.click(app.locator(".it").first, after=0.8)
    await st.highlight(app.locator(".body a").first)
    await st.say("信裡的連結帶著 token：拿到這個網址，就能改 alice 的密碼", 3.5)

    await st.js("step", 2); await st.js("focus", ["M", "K"]); await st.js("flow", ["e3"], "bad")
    await st.open(SOC_A, "🏢 Corp 公司 資安維運中心（SOAR）")
    await st.say("信一寄到，公司的 SOAR 就自動擷取信中網址，送去 urlscan 掃描", 3)
    await app.locator(".run", has_text="alice").first.wait_for()
    await st.highlight(app.locator(".run", has_text="alice").first.locator("tr").nth(1))
    await st.say("設定是「公開」：重設連結和 token 原封不動進了公開紀錄", 3.5)

    await st.js("step", 3); await st.js("focus", ["A", "K"]); await st.js("flow", ["e4"], "bad")
    await st.open(SCAN + "/", "🕵️ 攻擊者的瀏覽器")
    await st.say("攻擊者打開 urlscan：首頁就列著最近的公開掃描", 2.5)
    await st.type(app.locator("input[name=q]"), "domain:demomart.localhost")
    await st.click(app.locator("form button"), nav=True, after=0.5)
    reset_row = app.locator("tr", has_text="reset-password").first
    await st.highlight(reset_row)
    await st.say("搜尋商城網域，馬上找到 alice 的重設連結", 3)
    await st.click(reset_row.locator("a"), nav=True, after=1.5)

    await st.js("step", 4); await st.js("focus", ["A", "S"]); await st.js("flow", ["e5"], "bad")
    await st.click(app.locator("#target"), nav=True, after=0.5)
    await st.say("點開連結，直接進到 alice 的「設定新密碼」頁", 2)
    await st.type(app.locator("input[name=password]"), "attacker-2026")
    await st.click(app.locator("form button"), nav=True, after=1.2)
    await st.click(app.locator("a.btn", has_text="前往登入"), nav=True, after=0.3)
    await st.say("攻擊者用新密碼登入 alice 的帳號")
    await st.type(app.locator("input[name=email]"), "alice@corp.example")
    await st.type(app.locator("input[name=password]"), "attacker-2026")
    await st.click(app.locator("form button"), nav=True, after=0.5)
    await st.say("地址、付款卡、訂單全都看得到：帳號被接管，而 alice 什麼都沒做錯", 4.5)

    # ── Scenario 2: LinkLeak Guard deployed ───────────────────────────────────
    await st.js("card", "情境二：導入 LinkLeak Guard", ["模組一：送審閘道（裝在公司的 SOC）", "模組二：外洩監控（裝在網站方）"], "#4ade80")
    serve("llg.gateway:app", 8000)
    await st.js("scene", {"pill": "情境二-A：送審閘道", "color": "#4ade80", "title": "情境二-A：公司導入送審閘道",
                          "labels": {"U": ["使用者", "bob"], "M": ["Corp 公司", "信箱＋SOAR"]},
                          "steps": ["SOC 把送審位址改成 LinkLeak Guard", "bob 忘記密碼，申請重設",
                                    "閘道發現 token → 遮罩＋改私人", "攻擊者搜尋：找不到 bob 的連結"]})
    await st.open(SOC_A, "🏢 Corp 公司 資安維運中心（SOAR）")
    await st.wait(3.5)
    await st.js("hideCard")

    await st.js("step", 0); await st.js("focus", ["M", "G"]); await st.js("flow", ["e3g1", "e3g2"], "good")
    await st.say("SOC 只改一個設定：把掃描 API 位址換成 LinkLeak Guard", 1.5)
    await st.click(app.locator("#sw"), after=1.2)
    await st.highlight(app.locator(".set"))
    await st.say("閘道的 API 和 urlscan 相同，playbook 其他部分完全不用改", 3)

    await st.js("step", 1); await st.js("focus", ["U", "S"]); await st.js("flow", ["e1"], "info")
    await st.open(SHOP + "/forgot", "👨 bob 的瀏覽器")
    await st.say("這次換 bob 忘記密碼")
    await st.type(app.locator("input[name=email]"), "bob@corp.example")
    await st.click(app.locator("form button"), nav=True, after=1)

    await st.js("step", 2); await st.js("focus", ["M", "G", "K"]); await st.js("flow", ["e2", "e3g1", "e3g2"], "good")
    await st.open(SOC_A, "🏢 Corp 公司 資安維運中心（SOAR）")
    run_b = app.locator(".run", has_text="bob").first
    await run_b.wait_for()
    await st.say("SOAR 照樣自動送審，但這次先經過閘道", 2)
    await st.highlight(run_b.locator("tr", has_text="reset-password"))
    await st.say("重設連結有 token → 遮罩成 REDACTED，並改成私人掃描", 3.5)
    await st.highlight(run_b.locator("tr").last)
    await st.say("沒有鑰匙的網址（商城首頁）照常公開，社群的威脅情資不受影響", 3.5)

    await st.js("step", 3); await st.js("focus", ["A", "K"]); await st.js("flow", ["e4"], "bad")
    await st.open(SCAN + "/?q=domain:demomart.localhost", "🕵️ 攻擊者的瀏覽器")
    await st.say("攻擊者再搜尋一次：只看得到 alice 那條舊的和商城首頁，沒有 bob 的重設連結", 4.5)

    # ── Scenario 2-B: leak from a company without the gateway; the site's own monitor stops it ──
    await st.js("scene", {"pill": "情境二-B：外洩監控", "color": "#fbbf24", "title": "情境二-B：別家公司外洩，網站自己止血",
                          "ghost": ["G"], "hide": ["e3g1", "e3g2"],
                          "labels": {"U": ["使用者", "carol"], "M": ["Partner 公司", "未導入閘道"]},
                          "steps": ["另一家公司的 carol 申請重設", "她公司的 SOAR 照樣公開送審", "商城的外洩監控幾秒內發現",
                                    "向商城後端驗證 → 一鍵作廢", "攻擊者打開連結：已失效"]})
    await st.js("step", 0); await st.js("focus", ["U", "S"]); await st.js("flow", ["e1"], "info")
    await st.open(SHOP + "/forgot", "👩 carol 的瀏覽器")
    await st.say("carol 在另一家公司（partner.example），她的公司還沒導入閘道")
    await st.type(app.locator("input[name=email]"), "carol@partner.example")
    await st.click(app.locator("form button"), nav=True, after=0.8)

    await st.js("step", 1); await st.js("focus", ["M", "K"]); await st.js("flow", ["e2", "e3"], "bad")
    await st.open(SOC_B, "🏢 Partner 公司 SOAR")
    run_c = app.locator(".run", has_text="carol").first
    await run_c.wait_for()
    await st.highlight(run_c.locator("tr", has_text="reset-password"))
    await st.say("她公司的 SOAR 把重設連結公開送審：外洩又發生了", 3.5)

    await st.js("step", 2); await st.js("focus", ["N", "K"]); await st.js("flow", ["e6"], "warn")
    await st.open(GUARD, "🏪 DemoMart 資安人員")
    row_c = app.locator("#alerts tr", has_text="carol")
    await row_c.wait_for()
    await st.highlight(row_c)
    await st.say("但 DemoMart 部署了外洩監控：每 2 秒巡檢公開紀錄，幾秒內就抓到 carol 的連結", 4)
    await st.highlight(app.locator("#alerts tr", has_text="alice"))
    await st.say("alice 那條也被找到，狀態「已使用」：提示這個帳號可能已被接管，要通知她", 4)

    await st.js("step", 3); await st.js("focus", ["N", "S"]); await st.js("flow", ["e7"], "good")
    await st.highlight(row_c.locator("td").nth(4))
    await st.say("監控不點開連結，而是拿 token 問商城後端：carol 的 token 仍有效", 3.5)
    await st.say("資安人員按下「一鍵作廢 token」")
    await st.click(row_c.locator("button"), after=2.5)
    await st.highlight(app.locator("#alerts tr", has_text="carol"))
    await st.say("商城把 token 作廢：狀態變成「已作廢」", 3)

    await st.js("step", 4); await st.js("focus", ["A", "S"]); await st.js("flow", ["e4", "e5"], "bad")
    await st.open(SCAN + "/?q=domain:demomart.localhost", "🕵️ 攻擊者的瀏覽器")
    carol_row = app.locator("tr", has_text="reset-password").first
    await st.highlight(carol_row)
    await st.say("攻擊者在公開紀錄找到 carol 的連結……", 2.5)
    await st.click(carol_row.locator("a"), nav=True, after=0.8)
    await st.click(app.locator("#target"), nav=True, after=0.5)
    await st.say("……但連結已被作廢，打不開：carol 的帳號安全", 4)
    await st.js("step", 5)

    await st.js("card", "總結", ["送出前：送審閘道遮罩 token → 鑰匙不外流", "外洩後：網站的監控幾秒內發現 → 一鍵作廢",
                               "github.com/tsai0815/linkleakguard"], "#60a5fa")
    await st.wait(7)


async def main():
    if not CHROME:
        raise SystemExit("Chrome not found: set CHROME=/path/to/chrome")
    serve("mock_urlscan:app", 8002)
    serve("testsite:app", 8001)
    serve("corp:app", 8003, CORP_DOMAIN="corp.example", CORP_NAME="Corp 公司")
    serve("corp:app", 8004, CORP_DOMAIN="partner.example", CORP_NAME="Partner 公司")
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        page = await browser.new_page(viewport={"width": 1920, "height": 1080})
        await page.set_content((ROOT / "demo" / "stage.html").read_text(encoding="utf-8"))
        await page.evaluate("card('LinkLeak Guard 實機 Demo', ['防止 URL 掃描服務外洩敏感連結 · 第九組', "
                            "'以下是實際操作的螢幕錄影：每個點擊與結果都真的發生', "
                            "'離線環境：自建商城、信箱、SOAR 與模擬 urlscan，帳號與 token 皆為假資料'], '#60a5fa')")
        await page.wait_for_timeout(700)
        rec = Recorder(OUT)
        cdp = await page.context.new_cdp_session(page)

        async def on_frame(f):
            rec.frame(base64.b64decode(f["data"]))
            try:
                await cdp.send("Page.screencastFrameAck", {"sessionId": f["sessionId"]})
            except Exception:
                pass  # recording already stopped

        cdp.on("Page.screencastFrame", lambda f: asyncio.ensure_future(on_frame(f)))
        await cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 90, "maxWidth": 1920, "maxHeight": 1080})
        try:
            await run(Stage(page))
        finally:
            await cdp.send("Page.stopScreencast")
            rec.close()
            await browser.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        for proc in PROCS:
            proc.terminate()
        shutil.rmtree(TMP, ignore_errors=True)
    print(OUT)
