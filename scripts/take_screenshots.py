"""Camty 面板截图：启动 FastAPI → 登录 → playwright 页签截图。

输出到 docs/screenshots/（文章配图用）。
跑法：python scripts/take_screenshots.py
"""

import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import camty  # noqa: F401
from camty.adapters.browser import _browser_executable, _launch_args, _playwright

HERE = Path(__file__).resolve().parent.parent
OUT = HERE / "docs" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)
TOKEN = "screenshot-token"
PORT = 47232

env = dict(os.environ)
env["CAMTY_PANEL_TOKEN"] = TOKEN

# 1) 启动 FastAPI
server = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "camty.api.app:app", "--port", str(PORT)],
    cwd=str(HERE), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(3)
print(f"[server] FastAPI 已启动 :{PORT}")

try:
    with _playwright() as p:
        args, ignore = _launch_args(False)  # 不带 stealth（截图用）
        browser = p.chromium.launch(headless=True, executable_path=_browser_executable(p),
                                     args=args, ignore_default_args=ignore)
        ctx = browser.new_context(viewport={"width": 1600, "height": 1000})
        page = ctx.new_page()

        # 2) 登录
        page.goto(f"http://127.0.0.1:{PORT}/login", timeout=15000)
        page.fill("#token", TOKEN)
        page.click("#loginBtn")
        page.wait_for_url(f"http://127.0.0.1:{PORT}/", timeout=15000)
        page.wait_for_selector("#engSel option", state="attached", timeout=15000)
        page.wait_for_function("!document.querySelector('.sk-grid')", timeout=15000)

        # 3) 仪表盘（选 wbssr 交战——数据最多）
        page.select_option("#engSel", "wbssr")
        page.wait_for_timeout(2500)
        page.wait_for_function("!document.querySelector('.sk-grid')", timeout=15000)
        page.screenshot(path=str(OUT / "01-dashboard.png"), full_page=False)
        print("[截图] dashboard ✓")

        shots = [
            ("findings", "02-findings.png", 2000, "findings"),
            ("assets", "03-assets-fdg.png", 5000, "assets-fdg"),
            ("graph", "04-graph.png", 2000, "graph"),
            ("tasks", "05-tasks.png", 2000, "tasks"),
            ("traffic", "06-traffic.png", 2000, "traffic"),
            ("commands", "07-commands.png", 2000, "commands"),
        ]
        for tab, fname, wait_ms, label in shots:
            page.click(f"nav button[data-tab='{tab}']")
            page.wait_for_function("!document.querySelector('.sk-grid')", timeout=15000)
            page.wait_for_timeout(wait_ms)
            page.screenshot(path=str(OUT / fname), full_page=False)
            print(f"[截图] {label} ✓")

        # 4) 全页截图（README banner 用）
        page.click("nav button[data-tab='dash']")
        page.wait_for_function("!document.querySelector('.sk-grid')", timeout=15000)
        page.wait_for_timeout(2000)
        page.screenshot(path=str(OUT / "08-dashboard-full.png"), full_page=True)
        print("[截图] full-page ✓")

        browser.close()
finally:
    server.terminate()
    print("[server] 已停止")

# 列出产出
for f in sorted(OUT.glob("*.png")):
    print(f"  {f.name}  {f.stat().st_size // 1024}KB")
