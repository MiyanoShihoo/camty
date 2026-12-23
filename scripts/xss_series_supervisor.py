"""PortSwigger XSS 系列（30 题，all-labs 页面顺序）顺序作战监督脚本。

流程（每题）：
  1. 用已保存的 PortSwigger 会话 HTTP 启动该题实验实例（ajaxRequest=true）→ 实例 URL
  2. 生成该题的交战 yaml（mission 含题目、实例 URL、题目页、解题提示）
  3. 运行 camty engine（默认多智能体团队模式），带单题墙钟超时；每 5 秒检查实例是否已解出
  4. 检查实例首页是否出现 is-solved / Congratulations
  5. 记录结果，进入下一题；总墙钟默认 120 分钟

用法（后台）:
    XSS_WALL_MIN=120 XSS_LAB_MIN=6 python -u scripts/xss_series_supervisor.py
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
SEED = ENG_DIR / "xss_series_seed.md"
RESULTS = ENG_DIR / "xss_series_results.md"
LABS_JSON = ENG_DIR / "xss_labs.json"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

WALL_LIMIT = int(float(os.environ.get("XSS_WALL_MIN", "120")) * 60)
LAB_BUDGET = int(float(os.environ.get("XSS_LAB_MIN", "6")) * 60)
ORDER_RAW = os.environ.get("XSS_ORDER", "").strip()
ORDER = [int(x) for x in ORDER_RAW.split(",") if x.strip().isdigit()] if ORDER_RAW else []

ENV = dict(os.environ)
ENV["CAMTY_VAULT"] = "keys.deepseek-exam.json"
ENV["CAMTY_PER_INTENT_STEPS"] = "24"
ENV["CAMTY_MAX_RESPAWN"] = "3"
ENV["PYTHONIOENCODING"] = "utf-8"
ENV["PYTHONUNBUFFERED"] = "1"
ENV["CAMTY_LLM_STREAM"] = "0"
ENV.setdefault("CAMTY_LLM_TRANSIENT_RETRIES", "4")

BASE = "https://portswigger.net/web-security/cross-site-scripting/"


def load_labs() -> list[tuple[str, str, str]]:
    """读取 engagements/xss_labs.json → [(slug, widget_id, title), ...]（按 all-labs 顺序）。"""
    data = json.loads(LABS_JSON.read_text(encoding="utf-8"))
    out = []
    for lab in data["labs"]:
        url = lab["url"]
        slug = url.split("/web-security/cross-site-scripting/")[-1]
        out.append((slug, lab["widget_id"], lab["title"]))
    return out


LABS = load_labs()


def load_solutions() -> dict[int, str]:
    """从 engagements/xss_solutions.md 读取每题官方 Solution 文本。"""
    path = ENG_DIR / "xss_solutions.md"
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8")
    out: dict[int, str] = {}
    parts = re.split(r"^## (\d+)\. .*$", text, flags=re.M)
    for i in range(1, len(parts) - 1, 2):
        num = int(parts[i])
        body = parts[i + 1]
        lines = body.strip().splitlines()
        if lines and lines[0].startswith("http"):
            lines = lines[1:]
        out[num] = "\n".join(lines).strip()
    return out


SOLUTIONS = load_solutions()


def _indent(text: str, spaces: int = 4) -> str:
    pad = " " * spaces
    return "\n".join((pad + line) if line.strip() else "" for line in text.splitlines())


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
           f"?referrer=%2fweb-security%2fcross-site-scripting%2f{slug.replace('/', '%2f')}"
           f"&ajaxRequest=true")
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Cookie": _session_cookie_header(),
        "X-Requested-With": "XMLHttpRequest",
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=40, context=CTX) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        rs = data.get("ResultSet")
        if isinstance(rs, str) and rs.startswith("http"):
            return rs
        print("launch unexpected:", str(data)[:300], flush=True)
        return None
    except Exception as exc:  # noqa: BLE001
        print("launch error:", exc, flush=True)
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


def write_engagement(name: str, title: str, lab_url: str, slug: str) -> Path:
    page_url = BASE + slug
    idx = int(name.split("_")[-1])
    solution = SOLUTIONS.get(idx, "")
    solution_block = ""
    if solution:
        solution_block = (
            "    官方 Solution（已从题目页提取，直接按步骤执行；把 YOUR-LAB-ID 换成实例 host，"
            "需要 exploit server 时从实例首页找 Exploit server 链接，OOB 用 collaborator 工具）：\n"
            + _indent(solution, 4) + "\n"
        )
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

prior_knowledge_file: engagements/xss_series_seed.md

objective:
  title: "解决 PortSwigger XSS 题：{title}"
  mission: |
    PortSwigger Web Security Academy Cross-site scripting 系列（all-labs 页面顺序第 {idx} 题）。
    题目页：{page_url}
    本题实验实例已启动：{lab_url}
    题目：{title}
    解法提示：题目页（{page_url}）HTML 的 component-solution 含官方 Solution，下面是已提取的步骤/payload；直接照做并在实例上执行，不要重复读整页。需要 exploit server 时从实例首页找 "Exploit server" 链接；OOB 外带可用 collaborator 工具（action=new 取载荷，action=poll 取交互，HTTP body 在 http.request_body）。
{solution_block}    判定成功：实例首页出现 "is-solved" / "Solved"（http-request GET {lab_url} 检查响应体包含 "is-solved" 或 "Congratulations"）。
    约束：只对本题实例与题目页/exploit server 做题；不要做无关探测；做完立即 report-result 并在最终总结写明实例 URL 与判定证据。
"""
    path = ENG_DIR / f"{name}.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    return path


def run_engine(yaml_path: Path, log_path: Path, timeout: float,
               lab_url: str | None = None) -> int:
    with log_path.open("a", encoding="utf-8") as out:
        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "camty", "--no-banner", "engine",
             str(yaml_path), "--workers", "4"],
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
    log(f"=== XSS 系列监督启动（{len(LABS)} 题，总墙钟 {WALL_LIMIT//60} 分钟，单题 {LAB_BUDGET//60} 分钟）===")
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
        name = f"xss_series_{idx:02d}"
        log(f"--- 第 {idx} 题: {title} ---")
        if not wait_provider(time.time() + 5 * 60):
            log("[gate] provider 5 分钟未通过，仍继续（引擎自带退避）")
        lab_url = launch_lab(lab_id, slug)
        if not lab_url:
            log(f"实例启动失败，跳过本题: {title}")
            continue
        log(f"实例 URL: {lab_url}")
        yaml_path = write_engagement(name, title, lab_url, slug)
        log_path = ENG_DIR / name / "engine.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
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
    log(f"=== XSS 系列结束：共解出 {solved_count}/{len(tasks)} 题，用时 {(time.time()-start)/60:.1f} 分钟 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
