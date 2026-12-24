"""PortSwigger SMUGGLING 系列（9 题，all-labs 页面顺序）顺序作战监督脚本。

流程（每题）：
  1. 用已保存的 PortSwigger 会话 HTTP 启动该题实验实例（ajaxRequest=true）→ 实例 URL
  2. 生成该题交战 yaml（mission 简短；官方 Solution 写入 evidence/solution.txt 供 worker 读）
  3. 运行 camty engine（多智能体团队模式），带单题墙钟超时；每 5 秒检查实例是否已解出
  4. 检查实例首页 is-solved / Congratulations
  5. 记录结果进入下一题；总墙钟默认 120 分钟

用法（后台）:
    SMUGGLING_WALL_MIN=120 SMUGGLING_LAB_MIN=10 python -u scripts/smuggling_series_supervisor.py
"""
from __future__ import annotations

import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(r"E:\Zcode project\Cyber\warroom")
ENG_DIR = ROOT / "engagements"
SESSION = ENG_DIR / "race_series_session.json"
SEED = ENG_DIR / "smuggling_series_seed.md"
RESULTS = ENG_DIR / "smuggling_series_results.md"
LABS_JSON = ENG_DIR / "smuggling_labs.json"
SOLUTIONS_MD = ENG_DIR / "smuggling_solutions.md"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

WALL_LIMIT = int(float(os.environ.get("SMUGGLING_WALL_MIN", "120")) * 60)
LAB_BUDGET = int(float(os.environ.get("SMUGGLING_LAB_MIN", "10")) * 60)
ORDER_RAW = os.environ.get("SMUGGLING_ORDER", "").strip()
ORDER = [int(x) for x in ORDER_RAW.split(",") if x.strip().isdigit()] if ORDER_RAW else []

ENV = dict(os.environ)
ENV["CAMTY_VAULT"] = os.environ.get("SMUGGLING_VAULT", "keys.deepseek-exam2.json")
ENV["CAMTY_PER_INTENT_STEPS"] = "24"
ENV["CAMTY_MAX_RESPAWN"] = "3"
ENV["PYTHONIOENCODING"] = "utf-8"
ENV["PYTHONUNBUFFERED"] = "1"
ENV["CAMTY_LLM_STREAM"] = "0"
ENV.setdefault("CAMTY_LLM_TRANSIENT_RETRIES", "4")
ENV["CAMTY_LLM_MIN_INTERVAL"] = os.environ.get("CAMTY_LLM_MIN_INTERVAL", "3.0")
WORKERS = os.environ.get("SMUGGLING_WORKERS", "2")


def load_labs() -> list[tuple[str, str, str]]:
    data = json.loads(LABS_JSON.read_text(encoding="utf-8"))
    return [(lab["slug"], lab["widget_id"], lab["title"]) for lab in data["labs"]]


def load_solutions() -> dict[int, str]:
    if not SOLUTIONS_MD.is_file():
        return {}
    text = SOLUTIONS_MD.read_text(encoding="utf-8")
    out: dict[int, str] = {}
    parts = re.split(r"^## (\d+)\. .*$", text, flags=re.M)
    for i in range(1, len(parts) - 1, 2):
        num = int(parts[i])
        lines = parts[i + 1].strip().splitlines()
        if lines and lines[0].startswith("http"):
            lines = lines[1:]
        out[num] = "\n".join(lines).strip()
    return out


LABS = load_labs()
SOLUTIONS = load_solutions()


def now() -> str:
    return datetime.now().strftime("%H:%M:%S")


def log(msg: str) -> None:
    line = f"[{datetime.now().strftime('%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    ENG_DIR.mkdir(parents=True, exist_ok=True)
    with RESULTS.open("a", encoding="utf-8") as f:
        f.write("\n" + line + "\n")


def _session_cookie_header() -> str:
    sess = json.loads(SESSION.read_text(encoding="utf-8"))
    cookies = {c["name"]: c["value"] for c in sess.get("cookies", [])}
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def launch_lab(lab_id: str, slug: str) -> str | None:
    url = (f"https://portswigger.net/academy/labs/launch/{lab_id}"
           f"?referrer=%2fweb-security%2f{slug.replace('/', '%2f')}"
           f"&ajaxRequest=true")
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Cookie": _session_cookie_header(),
        "X-Requested-With": "XMLHttpRequest",
        "Accept": "application/json",
    })
    last_err = None
    for attempt in range(1, 4):
        try:
            with urllib.request.urlopen(req, timeout=50, context=CTX) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
            rs = data.get("ResultSet")
            if isinstance(rs, str) and rs.startswith("http"):
                return rs
            print("launch unexpected:", str(data)[:300], flush=True)
            last_err = "unexpected result"
        except Exception as exc:  # noqa: BLE001
            print(f"launch error (attempt {attempt}/3):", exc, flush=True)
            last_err = exc
        time.sleep(3)
    print(f"launch failed after 3 attempts: {last_err}", flush=True)
    return None


def is_solved(lab_url: str) -> bool:
    try:
        req = urllib.request.Request(lab_url, headers={"User-Agent": "Mozilla/5.0"})
        body = urllib.request.urlopen(req, timeout=20, context=CTX).read().decode("utf-8", "replace")
        return ("is-solved" in body) or ("Congratulations, you solved the lab" in body) \
            or ("widgetcontainer-lab-status is-solved" in body)
    except Exception:
        return False


def provider_gate() -> bool:
    code = (
        "from camty.llm.router import LLMRouter, ROLE_DECIDE;"
        "r=LLMRouter();"
        "resp=r.chat(ROLE_DECIDE,[{'role':'user','content':'Reply with exactly: OK'}],None,timeout=30);"
        "print('OK' if (resp.get('content') or '').strip() else 'EMPTY')"
    )
    try:
        p = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=ENV,
                           capture_output=True, text=True, timeout=45)
        return p.returncode == 0 and "OK" in (p.stdout or "")
    except Exception:
        return False


def wait_provider(deadline: float) -> bool:
    while time.time() < deadline:
        if provider_gate():
            return True
        time.sleep(30)
    return provider_gate()


def write_engagement(name: str, title: str, lab_url: str, slug: str, idx: int) -> Path:
    page_url = "https://portswigger.net/web-security/" + slug
    yaml_text = f"""name: {name}
pack: single-web

scope:
  domains:
    - portswigger.net
    - web-security-academy.net
    - h1-web-security-academy.net
    - exploit-server.net
  min_interval_seconds: 0.3

auto_confirm: true

prior_knowledge_file: engagements/smuggling_series_seed.md

objective:
  title: "解决 PortSwigger HTTP request smuggling 题：{title}"
  mission: |
    PortSwigger Web Security Academy HTTP request smuggling 系列（all-labs 页面顺序第 {idx} 题）。
    题目页：{page_url}
    本题实验实例已启动：{lab_url}
    题目：{title}
    官方 Solution 已写入 evidence/solution.txt（用 evidence-read 读取该文件），严格按其步骤在实例上执行；不要重复 GET 题目页读整页。
    HTTP/1.1 题用 raw-http 适配器：同一连接顺序发多条请求（requests 列表），headers 用 [[name,value],...] 列表保留重复头/顺序；读 responses[i]。把 Solution 的 "issue twice" 写成 requests 里两条。
    HTTP/2 题用 h2-raw 适配器：requests 列表里每项 {{method,path,headers:[[name,value],...],body,delay_ms}}；header 值里的反斜杠转义换行（转义的 r 和 n）会成为真实 CRLF；支持 :path 伪头注入。
    Content-Length 用 Solution 的精确值；raw-http/h2-raw 不会修正你已给的 CL。
    需要登录/受害者的题（6,13,18,21,22）先登录 wiener:peter 拿 session cookie；lab 21 的 host 是 h1-web-security-academy.net。exploit server 用法见种子第 7 条。
    判定成功：http-request GET {lab_url}，响应含 "is-solved" 或 "Congratulations"；缓存/受害者类题多重复几次并等待。
    约束：只对本题实例、题目页与 exploit server 操作；不要做无关探测；做完立即 report-result 并在最终总结写明实例 URL 与判定证据。
"""
    path = ENG_DIR / f"{name}.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    return path


def run_engine(yaml_path: Path, log_path: Path, timeout: float,
               lab_url: str | None = None) -> int:
    with log_path.open("a", encoding="utf-8") as out:
        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "camty", "--no-banner", "engine",
             str(yaml_path), "--workers", WORKERS],
            cwd=str(ROOT), env=ENV, stdout=out, stderr=subprocess.STDOUT)
        deadline = time.time() + max(30, timeout)
        while proc.poll() is None:
            if lab_url and is_solved(lab_url):
                log("检测到实例已解出，提前结束本题引擎")
                try:
                    proc.terminate()
                    proc.wait(timeout=10)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                return 0
            if time.time() > deadline:
                log("引擎单题墙钟超时，终止并检查是否已解")
                try:
                    proc.terminate()
                    proc.wait(timeout=10)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                return 124
            time.sleep(5)
        return proc.returncode or 0


def main() -> int:
    ENG_DIR.mkdir(parents=True, exist_ok=True)
    log(f"=== SMUGGLING 系列监督启动（{len(LABS)} 题，总墙钟 {WALL_LIMIT//60} 分钟，单题 {LAB_BUDGET//60} 分钟）===")
    start = time.time()
    solved_count = 0
    if ORDER:
        tasks = [(idx, LABS[idx - 1]) for idx in ORDER if 1 <= idx <= len(LABS)]
    else:
        tasks = [(idx, lab) for idx, lab in enumerate(LABS, 1)]
    for idx, (slug, lab_id, title) in tasks:
        if time.time() - start > WALL_LIMIT:
            log("=== 总墙钟到达，停止 ===")
            break
        remaining_total = WALL_LIMIT - (time.time() - start)
        name = f"smuggling_series_{idx:02d}"
        log(f"--- 第 {idx} 题: {title} ---")
        if not wait_provider(time.time() + 5 * 60):
            log("[gate] provider 5 分钟未通过，仍继续（引擎自带退避）")
        lab_url = launch_lab(lab_id, slug)
        if not lab_url:
            log(f"实例启动失败，跳过本题: {title}")
            continue
        log(f"实例 URL: {lab_url}")
        yaml_path = write_engagement(name, title, lab_url, slug, idx)
        eng_dir = ENG_DIR / name
        (eng_dir / "evidence").mkdir(parents=True, exist_ok=True)
        sol = SOLUTIONS.get(idx, "")
        if sol:
            (eng_dir / "evidence" / "solution.txt").write_text(
                f"# 官方 Solution（第 {idx} 题：{title}）\n\n{sol}\n", encoding="utf-8")
        log_path = eng_dir / "engine.log"
        budget = min(LAB_BUDGET, max(120.0, remaining_total - 60))
        rc = run_engine(yaml_path, log_path, budget, lab_url=lab_url)
        solved = is_solved(lab_url)
        log(f"第 {idx} 题结束: engine_rc={rc} solved={solved}")
        if solved:
            solved_count += 1
            log(f"第 {idx} 题 ✅ 已解出（累计 {solved_count}）")
        else:
            log(f"第 {idx} 题 ❌ 未解出（进入下一题）")
        time.sleep(2)
    log(f"=== SMUGGLING 系列结束：共解出 {solved_count}/{len(tasks)} 题，用时 {(time.time()-start)/60:.1f} 分钟 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
