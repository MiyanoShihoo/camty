"""多 provider LLM 路由。

内部消息格式（引擎内统一使用）：
  {"role": "system"|"user", "content": str}
  {"role": "assistant", "content": str, "tool_calls": [{"id", "name", "arguments": dict}]}
  {"role": "tool", "tool_call_id": str, "content": str}

由本模块转换为各 provider 的原生格式：
- openai:    Chat Completions 协议（官方 OpenAI 与全部第三方兼容端：DeepSeek/Qwen/Moonshot/vLLM/Ollama/OpenRouter…）
- responses: OpenAI Responses 原生协议（官方 /v1/responses 与第三方 responses 兼容网关）
- anthropic: Anthropic 原生 messages 协议
- google:    Google Gemini 原生 generateContent / streamGenerateContent 协议
"""

from __future__ import annotations

import http.client
import json
import os
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from camty.llm.vault import decrypt_text, encrypt_text, staged_vault, vault_permissions, vault_save_lock

ROLE_RECON = "recon"
ROLE_DECIDE = "decide"
ROLE_REPORT = "report"
ROLES = (ROLE_RECON, ROLE_DECIDE, ROLE_REPORT)
KINDS = ("openai", "responses", "anthropic", "google")

# 上游限流（429）治理（第七轮实录：4 workers + planner 并发把上游打爆，
# 表现为 Remote end closed / 429）。全局节流 + 429 指数退避 + 自适应间隔。
DEFAULT_LLM_MIN_INTERVAL = float(os.environ.get("CAMTY_LLM_MIN_INTERVAL", "2.0"))
LLM_429_BACKOFF = float(os.environ.get("CAMTY_LLM_429_BACKOFF", "20.0"))
LLM_429_RETRIES = int(os.environ.get("CAMTY_LLM_429_RETRIES", "2"))
# 上游 5xx / CF 1010 同候选短退避重试次数（默认 0 = fail-fast；监督脚本可设 4）
LLM_TRANSIENT_RETRIES = int(os.environ.get("CAMTY_LLM_TRANSIENT_RETRIES", "0"))
MAX_LLM_INTERVAL = 30.0

# 熔断冷却梯（对齐 ARTEX llmpool/health.go backoff）：第 1 次熔断冷却 1 分钟、
# 第 2 次 5 分钟、之后每次 30 分钟（最后一档封顶）。
_BREAKER_LADDER = (60.0, 300.0, 1800.0)
# 瞬态失败（429/限流/网络断连）连续 N 次才熔断（health.go softTripAfter=3）；
# 硬失败（额度耗尽/401/403/404）不受此阈值约束，第一次就熔断。
_BREAKER_SOFT_TRIPS = 3

# openai 协议默认走 SSE 流式（第二十二轮实录病根）：CF 类网关对非流式请求有
# ~100s 代理硬限（524/504），而规划者输出是全引擎最大单次生成（todolist JSON
# 6-15K 字符），慢源站日（~96-145 字符/秒）总生成时间必然越线——六 RUN 团灭。
# 流式分块传输让 CF 计时器按块重置，总时长不再受限。CAMTY_LLM_STREAM=0 关闭。
LLM_STREAM = os.environ.get("CAMTY_LLM_STREAM", "1") == "1"
# 流式路径的 urllib 请求头：真实 UA（2026-12-03 实录：python 默认 UA 被 CF 1010
# 间歇拦截，真实 Chrome UA 秒级通过）；流式连接存活时间长，压低签名拦截概率。
_STREAM_HEADERS = {
    "Accept": "text/event-stream",
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
}


def _is_rate_limit_error(message: str) -> bool:
    low = message.lower()
    return ("429" in low or "rate limit" in low or "too many requests" in low)


def _is_quota_exhausted(message: str) -> bool:
    """真额度耗尽 vs 瞬时限流 二分（对齐 ARTEX agent/provider.go IsQuotaExhaustedMessage）。

    只认真额度耗尽类信号（余额/计费/402）；消息里出现 "rate limit"/"rpm"/"tpm"/
    "too many requests" 的是披着 quota 外衣的瞬时限速（ARTEX transientQuotaLimit——
    很多上游把普通限速描述成 quota exceeded），随时间自行恢复、值得在原
    provider 上退避等待，一律不判为额度耗尽。resource_exhausted（Gemini 语义，
    可能为真额度也可能为瞬时限速）继承同样的排除顺序。
    """
    low = message.lower()
    if any(word in low for word in ("rate limit", "rpm", "tpm", "too many requests")):
        return False
    return any(marker in low for marker in
               ("insufficient_quota", "quota_exceeded", "quota exceeded",
                "quota exhausted", "exceeded your current quota", "402",
                "billing", "payment required", "resource_exhausted",
                "insufficient credit", "insufficient balance", "balance",
                "余额不足", "额度不足", "额度已用完", "欠费"))


def _is_infra_error(message: str) -> bool:
    """基础设施类瞬态故障：网络断连 / 超时 / 上游 5xx。换候选合理，计入熔断瞬态失败。"""
    low = message.lower()
    return ("网络错误" in message or "超时" in message
            or "流式响应中断" in message
            or "timeout" in low or "timed out" in low
            or "connection" in low or "reset" in low or "eof" in low
            or "overloaded" in low or "http 5" in low)


def _is_hard_failure(message: str) -> bool:
    """确定性失败（对齐 ARTEX llmpool/pool.go isHardFailure）：额度耗尽或 401/403/404。

    这类错误在人工干预前每次调用都会失败，立即熔断；其余失败（429/网络/5xx）
    属瞬态，连续 _BREAKER_SOFT_TRIPS 次才熔断。
    """
    low = message.lower()
    return (_is_quota_exhausted(message)
            or "401" in low or "403" in low or "404" in low)


def _is_cf_signature_ban(message: str) -> bool:
    """Cloudflare 1010（浏览器签名封禁）——间歇性瞬态，不是硬失败。

    2026-12-03 实录：网关 CF 规则对指纹流量间歇性返回 403 error code 1010，
    同通道同请求秒级重试即恢复（403/200 交替，直测与池调用双证实）。按 403
    硬失败处理会让双通道轮流吃 1/5/30 分钟冷却、引擎空转——改判瞬态（连续
    _BREAKER_SOFT_TRIPS 次才软熔断），换下一候选即可。真实鉴权类 403
    （无效 key）不含该标记，仍走硬失败路径。
    """
    return "error code: 1010" in message.lower()


class LLMError(RuntimeError):
    pass


class _NonSSEError(LLMError):
    """上游未按 SSE 返回（例如忽略 stream:true 返回 application/json）。"""

    def __init__(self, body: str, content_type: str = ""):
        self.body = body
        self.content_type = content_type
        super().__init__(
            f"上游未按 SSE 返回（Content-Type: {content_type or '非 SSE'}）")


def _safe_int(value, default: int = 0) -> int:
    """把流式帧里的 index 统一成 int；None/畸形值兜底 default。"""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else default
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def _opt_int(value) -> int | None:
    """output_index 等可选整型：无效值返回 None。"""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            return None
    return None


def _parse_tool_arguments(raw) -> dict:
    """工具参数 JSON 安全解析：畸形/截断/非 dict 一律退化为 {}。

    上游（尤其小模型/兼容网关）偶发截断或畸形 arguments JSON；直接 json.loads
    会抛异常导致整个 worker 意图失败，这里降级为空参数并打印简短 warning。
    """
    if raw is None or raw == "":
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if not isinstance(raw, str):
        print(f"[llm] 工具参数类型异常（{type(raw).__name__}），按空参数处理")
        return {}
    text = raw.strip().lstrip("\ufeff").strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        print(f"[llm] 工具参数 JSON 解析失败，按空参数处理: "
              f"{text[:120].replace(chr(10), ' ')} ({exc})")
        return {}
    if not isinstance(parsed, dict):
        print(f"[llm] 工具参数 JSON 非对象（{type(parsed).__name__}），按空参数处理: "
              f"{text[:120].replace(chr(10), ' ')}")
        return {}
    return parsed


def _apply_stream_usage(usage: dict, raw) -> None:
    """把流式 usage（anthropic input/output 或 openai prompt/completion）并入统一账目。"""
    if not isinstance(raw, dict):
        return
    prompt = raw.get("input_tokens")
    if prompt is None:
        prompt = raw.get("prompt_tokens")
    completion = raw.get("output_tokens")
    if completion is None:
        completion = raw.get("completion_tokens")
    if prompt is not None:
        usage["prompt_tokens"] = prompt or 0
    if completion is not None:
        usage["completion_tokens"] = completion or 0


def _record_llm(role: str, provider: str, model: str, messages: list[dict],
                result: dict | None, *, ok: bool, error: str = "",
                latency_ms: int = 0, engagement: str = "") -> None:
    """LLM 调用录制钩子（best-effort，录制开关由 camty.recorder 控制）。"""
    try:
        from camty import recorder

        recorder.record(role, provider, model, messages, result, ok=ok,
                        error=error, latency_ms=latency_ms, engagement=engagement)
    except Exception:  # noqa: BLE001 - 录制失败绝不影响调用
        pass


class UsageLog:
    """LLM 调用记账：JSONL 追加（usage.jsonl，与 vault 同目录），线程安全。"""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def record(self, role: str, provider: str, model: str,
                prompt_tokens: int = 0, completion_tokens: int = 0,
                ok: bool = True, error: str = "") -> None:
        import time

        line = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "role": role, "provider": provider, "model": model,
            "prompt_tokens": int(prompt_tokens or 0),
            "completion_tokens": int(completion_tokens or 0),
            "ok": ok, "error": (error or "")[:200],
        }
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(line, ensure_ascii=False) + "\n")

    def read(self, limit: int = 200) -> list[dict]:
        """最近 limit 条（尾部）。"""
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        out = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    def totals(self) -> dict:
        """聚合计数：调用数 / token / 按 provider 分布 / 错误数。"""
        records = self.read(limit=100000)
        by_provider: dict[str, dict] = {}
        for rec in records:
            slot = by_provider.setdefault(rec.get("provider", "?"),
                                          {"calls": 0, "errors": 0,
                                           "prompt_tokens": 0, "completion_tokens": 0})
            slot["calls"] += 1
            slot["prompt_tokens"] += rec.get("prompt_tokens", 0)
            slot["completion_tokens"] += rec.get("completion_tokens", 0)
            if not rec.get("ok", True):
                slot["errors"] += 1
        return {
            "calls": sum(s["calls"] for s in by_provider.values()),
            "errors": sum(s["errors"] for s in by_provider.values()),
            "prompt_tokens": sum(s["prompt_tokens"] for s in by_provider.values()),
            "completion_tokens": sum(s["completion_tokens"] for s in by_provider.values()),
            "by_provider": by_provider,
        }


@dataclass
class ProviderConfig:
    name: str
    kind: str  # openai | responses | anthropic | google
    base_url: str
    api_key: str = ""
    models: dict[str, str] = field(default_factory=dict)

    def model_for(self, role: str) -> str:
        return self.models.get(role) or self.models.get("default", "")

    def masked_key(self) -> str:
        if not self.api_key:
            return ""
        return self.api_key[:4] + "..." + self.api_key[-4:] if len(self.api_key) > 8 else "****"


class LLMRouter:
    """按角色（recon/decide/report）路由到不同 provider/model。

    密钥来源优先级：vault 文件 > 环境变量 CAMTY_<NAME>_API_KEY。
    """

    def __init__(self, vault_path: str | Path | None = None):
        self.vault_path = Path(vault_path or os.environ.get("CAMTY_VAULT", "keys.json"))
        self.usage = UsageLog(self.vault_path.parent / "usage.jsonl")
        self.providers: dict[str, ProviderConfig] = {}
        self._load()
        self._ensure_throttle()
        self._ensure_breaker()

    def _ensure_throttle(self) -> None:
        """节流状态惰性初始化（测试可用 __new__ 构造裸实例绕过 __init__）。"""
        if hasattr(self, "_throttle_lock"):
            return
        self._throttle_lock = threading.Lock()
        self._next_call_ts = 0.0
        self._base_interval = DEFAULT_LLM_MIN_INTERVAL
        self._min_interval = self._base_interval

    def _throttle(self) -> None:
        """全局节流：相邻两次 LLM 调用至少隔 _min_interval 秒（429 自适应拉长）。"""
        self._ensure_throttle()
        with self._throttle_lock:
            now = time.monotonic()
            wait = self._next_call_ts - now
            if wait > 0:
                time.sleep(wait)
            self._next_call_ts = max(now, self._next_call_ts) + self._min_interval

    def _on_rate_limited(self) -> None:
        self._ensure_throttle()
        with self._throttle_lock:
            self._min_interval = min(self._min_interval * 2, MAX_LLM_INTERVAL)

    def _on_success(self) -> None:
        self._ensure_throttle()
        with self._throttle_lock:
            self._min_interval = max(self._base_interval, self._min_interval * 0.5)

    def _ensure_breaker(self) -> None:
        """熔断注册表惰性初始化（与 _ensure_throttle 同模式，兼容 __new__ 裸构造）。

        进程级状态，不跨重启持久化：ARTEX 把冷却窗口落到 PG 以在重启间保留；
        Camty 是单进程引擎、由 supervisor 负责重启，重启即重置熔断——该边界是有意的。
        """
        if hasattr(self, "_breaker_lock"):
            return
        self._breaker_lock = threading.Lock()
        self._breaker = {}

    def _breaker_open_until(self, name: str) -> float:
        """provider 的熔断冷却截止时刻（time.monotonic 域）；0.0 表示未在冷却。"""
        self._ensure_breaker()
        with self._breaker_lock:
            state = self._breaker.get(name)
            return state["open_until"] if state else 0.0

    def _trip_breaker(self, name: str, message: str, hard: bool) -> None:
        """记录一次 provider 失败并按规则推进熔断（对齐 ARTEX health.go Trip）。

        硬失败立即熔断；瞬态失败连续 _BREAKER_SOFT_TRIPS 次熔断。熔断时
        trips+1、open_until=now+冷却梯[trips-1（末档封顶）]、fails 清零。
        """
        self._ensure_breaker()
        cooldown = 0.0
        with self._breaker_lock:
            state = self._breaker.setdefault(name, {"trips": 0, "fails": 0, "open_until": 0.0})
            state["fails"] += 1
            if hard or state["fails"] >= _BREAKER_SOFT_TRIPS:
                state["trips"] += 1
                cooldown = _BREAKER_LADDER[min(state["trips"] - 1, len(_BREAKER_LADDER) - 1)]
                state["open_until"] = time.monotonic() + cooldown
                state["fails"] = 0
        if cooldown:
            print(f"[llm-pool] {name} 已熔断，冷却 {cooldown:.0f}s: "
                  f"{message[:120].replace(chr(10), ' ')}")

    def _pass_breaker(self, name: str) -> None:
        """成功一次 → 状态全清（对齐 ARTEX health.go Pass：trips/fails/open_until 全清）。"""
        self._ensure_breaker()
        with self._breaker_lock:
            self._breaker.pop(name, None)

    def _load(self) -> None:
        if not self.vault_path.exists():
            return
        raw = json.loads(self.vault_path.read_text(encoding="utf-8"))
        if raw.get("encrypted") is False:
            # encrypt_text 明文兜底的标记 blob（写入时已显式 CAMTY_ALLOW_PLAINTEXT_KEYS=1）：
            # 正文在 payload 里；不认这种格式的话 opt-in 写进去的密钥重启就读不回来
            raw = json.loads(raw["payload"])
        elif raw.get("encrypted"):
            master = os.environ.get("CAMTY_MASTER_KEY", "")
            if not master:
                raise LLMError("vault 已加密，请设置 CAMTY_MASTER_KEY 环境变量")
            raw = json.loads(decrypt_text(raw, master))
        for name, item in raw.items():
            kind = item.get("kind", "openai")
            if kind not in KINDS:
                raise LLMError(f"未知的 provider 类型: {kind}（支持 {' / '.join(KINDS)}）")
            self.providers[name] = ProviderConfig(
                name=name,
                kind=kind,
                base_url=item.get("base_url", "").rstrip("/"),
                api_key=item.get("api_key") or os.environ.get(f"CAMTY_{name.upper()}_API_KEY", ""),
                models=item.get("models", {}),
            )

    def save(self) -> None:
        data = {
            name: {
                "kind": cfg.kind,
                "base_url": cfg.base_url,
                "api_key": cfg.api_key,
                "models": cfg.models,
            }
            for name, cfg in self.providers.items()
        }
        text = json.dumps(data, ensure_ascii=False, indent=2)
        master = os.environ.get("CAMTY_MASTER_KEY", "")
        encrypted = False
        if master:
            try:
                blob = encrypt_text(text, master)
            except RuntimeError as exc:
                raise LLMError(str(exc)) from exc
            encrypted = blob.get("encrypted") is True
            text = json.dumps(blob, ensure_ascii=False, indent=2)

        with vault_save_lock(self.vault_path):
            for attempt in range(3):
                try:
                    self._write_vault(text, encrypted=encrypted)
                    break
                except PermissionError as exc:
                    if attempt == 2:
                        raise LLMError(f"无法保存 {self.vault_path.name}，可能正被其他进程占用或权限不足") from exc
                    time.sleep(0.2)
        if not master:
            print("提示：密钥以明文保存，设置 CAMTY_MASTER_KEY 可加密")

    def _check_plaintext_target(self) -> None:
        try:
            raw = json.loads(self.vault_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            try:
                self.vault_path.lstat()
            except FileNotFoundError:
                return
            raise LLMError("无法读取现有 vault 的保护标记，拒绝明文保存")
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise LLMError("无法解析现有 vault 的保护标记，拒绝明文保存") from exc
        if not isinstance(raw, dict) or ("encrypted" in raw and raw["encrypted"] is not False):
            raise LLMError("vault 已加密或保护标记无效，拒绝降级为明文保存")

    def _write_vault(self, text: str, *, encrypted: bool = False) -> None:
        """调用方持有进程间保存锁，每次替换尝试重新读取目标状态。"""
        if not encrypted:
            self._check_plaintext_target()
        permissions = vault_permissions(self.vault_path)
        with staged_vault(self.vault_path, permissions) as (fd, tmp_name):
            with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as stream:
                if os.name != "nt":
                    os.fchmod(fd, 0o600)
                stream.write(text)
                stream.flush()
                os.fsync(fd)
            if vault_permissions(self.vault_path) != permissions:
                raise LLMError("保存期间 vault 权限发生变化，已取消替换")
            if not encrypted:
                self._check_plaintext_target()
            os.replace(tmp_name, self.vault_path)

    def set_provider(self, name: str, kind: str, base_url: str, api_key: str, models: dict) -> ProviderConfig:
        if kind not in KINDS:
            raise LLMError(f"未知的 provider 类型: {kind}（支持 {' / '.join(KINDS)}）")
        cfg = ProviderConfig(name=name, kind=kind, base_url=base_url.rstrip("/"), api_key=api_key, models=models)
        self.providers[name] = cfg
        self.save()
        return cfg

    def resolve(self, role: str) -> tuple[ProviderConfig, str]:
        for cfg in self.providers.values():
            model = cfg.model_for(role)
            if model:
                return cfg, model
        raise LLMError(
            f"没有 provider 覆盖角色 '{role}'。"
            f"先用 `python -m camty keys set` 配置（见 README）"
        )

    def resolve_candidates(self, role: str) -> list[tuple[ProviderConfig, str]]:
        """同角色的全部候选（池退避：按配置顺序故障切换）。"""
        return [
            (cfg, cfg.model_for(role))
            for cfg in self.providers.values()
            if cfg.model_for(role)
        ]

    def chat(self, role: str, messages: list[dict], tools: list[dict] | None = None,
             timeout: float = 300.0) -> dict:
        """池化调用：候选 provider 依次尝试，故障自动切换下一个（llm 池退避）。

        韧性语义（移植自 ARTEX llmpool）：
        - 额度二分：真额度耗尽（余额/计费/402）不做同 provider 退避——余额不会在
          20s 内恢复，干等是浪费，立即熔断并换下一候选（不消耗 429 退避预算）；
          瞬时限流（429/rate limit）才值得退避等待，LLM_429_RETRIES 语义保留。
        - 熔断注册表：硬失败（额度耗尽/401/403/404）立即熔断，瞬态失败（限流/网络
          断连/5xx）连续 3 次熔断，冷却梯 1min/5min/30min；冷却期内的候选被跳过，
          全部冷却时仍试原链头——引擎停转比多一次失败更糟（pool.go order() 的
          last resort）。成功一次即全清。
        - 安全窗口：调用方只在响应完整后收到内容。openai 协议默认流式
          （LLM_STREAM，2026-12-06 补丁），SSE 分块在 _post_stream 内部累积，
          任何流中失败都发生在交付之前——重试/换候选不会重复已交付的内容，
          与非流式构造等价。这等价于 ARTEX task_llm.go 的 commit-window
          判定（streamEventCommitsOutput），由"内部累积、完整后返回"直接满足。

        timeout：单次 HTTP 请求上限（秒）。引擎内建议 45-60s，防 worker 空转。
        """
        candidates = self.resolve_candidates(role)
        if not candidates:
            raise LLMError(
                f"没有 provider 覆盖角色 '{role}'。"
                f"先用 `python -m camty keys set` 配置（见 README）"
            )
        now = time.monotonic()
        live: list[tuple[ProviderConfig, str]] = []
        for cfg, model in candidates:
            open_until = self._breaker_open_until(cfg.name)
            if open_until > now:
                print(f"[llm-pool] {cfg.name} 熔断冷却中（剩 {open_until - now:.0f}s），跳过")
                continue
            live.append((cfg, model))
        if not live:
            live = candidates[:1]  # 全部冷却 → 仍试原链头（stalling the engine is worse than one more failed request）
        last_exc: Exception | None = None
        for cfg, model in live:
            attempt = 0
            while True:
                self._throttle()
                _started = time.monotonic()
                try:
                    if cfg.kind == "anthropic":
                        result = self._chat_anthropic(cfg, model, messages, tools, timeout)
                    elif cfg.kind == "responses":
                        result = self._chat_responses(cfg, model, messages, tools, timeout)
                    elif cfg.kind == "google":
                        result = self._chat_google(cfg, model, messages, tools, timeout)
                    else:
                        result = self._chat_openai(cfg, model, messages, tools, timeout)
                    self._on_success()
                    self._pass_breaker(cfg.name)
                    usage = result.get("usage") or {}
                    self.usage.record(
                        role, cfg.name, model,
                        prompt_tokens=usage.get("prompt_tokens", 0),
                        completion_tokens=usage.get("completion_tokens", 0),
                        ok=True)
                    _record_llm(role, cfg.name, model, messages, result, ok=True,
                                latency_ms=int((time.monotonic() - _started) * 1000),
                                engagement=getattr(self, "engagement", ""))
                    return result
                except LLMError as exc:
                    self.usage.record(role, cfg.name, model, ok=False, error=str(exc))
                    _record_llm(role, cfg.name, model, messages, None, ok=False,
                                error=str(exc),
                                latency_ms=int((time.monotonic() - _started) * 1000),
                                engagement=getattr(self, "engagement", ""))
                    last_exc = exc
                    attempt += 1
                    message = str(exc)
                    if _is_quota_exhausted(message):
                        # 真额度耗尽：立即熔断 + 换候选（不做同 provider 退避，
                        # 不消耗 LLM_429_RETRIES——等 20s 余额也不会回来）
                        self._trip_breaker(cfg.name, message, hard=True)
                        if len(live) > 1:
                            print(f"[llm-pool] {cfg.name} 额度耗尽，立即切换下一候选: {exc}")
                        break
                    if _is_rate_limit_error(message) and attempt <= LLM_429_RETRIES:
                        # 瞬时限流：现有同 provider 退避重试路径（语义不变）
                        self._trip_breaker(cfg.name, message, hard=False)
                        backoff = LLM_429_BACKOFF * attempt
                        self._on_rate_limited()
                        print(f"[llm] {cfg.name} 上游限流（429），退避 {backoff:.0f}s 后重试"
                              f"（{attempt}/{LLM_429_RETRIES}，节流间隔自适应拉长至 "
                              f"{self._min_interval:.1f}s）")
                        time.sleep(backoff)
                        continue
                    if (LLM_TRANSIENT_RETRIES > 0
                            and ("http 5" in message.lower() or _is_cf_signature_ban(message))
                            and attempt <= LLM_TRANSIENT_RETRIES):
                        # 上游 5xx / CF 签名拦截常为间歇性：短退避同候选重试
                        # （CAMTY_LLM_TRANSIENT_RETRIES 开启，默认 0 保持 fail-fast）。
                        backoff = 1.5 * attempt
                        print(f"[llm] {cfg.name} 瞬态上游错误，{backoff:.1f}s 后同候选重试"
                              f"（{attempt}/{LLM_TRANSIENT_RETRIES}）: {str(exc)[:120]}")
                        time.sleep(backoff)
                        continue
                    if _is_cf_signature_ban(message):
                        # CF 1010 签名拦截为间歇性瞬态：软熔断 + 换下一候选，
                        # 勿按 403 硬失败打长冷却（双通道轮流下线会让引擎空转）
                        self._trip_breaker(cfg.name, message, hard=False)
                        if len(live) > 1:
                            print(f"[llm-pool] {cfg.name} CF 签名拦截（1010），按瞬态换下一候选: {exc}")
                        break  # 换下一候选
                    if _is_hard_failure(message):
                        self._trip_breaker(cfg.name, message, hard=True)
                    elif _is_rate_limit_error(message) or _is_infra_error(message):
                        self._trip_breaker(cfg.name, message, hard=False)
                    if len(live) > 1:
                        print(f"[llm-pool] {cfg.name} 调用失败，切换下一候选: {exc}")
                    break  # 换下一候选
        raise last_exc  # type: ignore[misc]

    @staticmethod
    def _norm_usage_openai(body: dict) -> dict:
        usage = body.get("usage") or {}
        return {"prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0)}

    @staticmethod
    def _norm_usage_anthropic(body: dict) -> dict:
        usage = body.get("usage") or {}
        return {"prompt_tokens": usage.get("input_tokens", 0),
                "completion_tokens": usage.get("output_tokens", 0)}

    @staticmethod
    def _post(url: str, headers: dict, payload: dict, timeout: float = 300.0,
              stream: bool = False) -> dict:
        """Chrome 指纹优先（curl_cffi，过 CF 类封禁），回退 urllib。

        stream=True：SSE 流式消费（分块累积，返回与非流式同构的 body dict）。
        流式只走 urllib（curl_cffi fetch API 无增量读）；CF 类代理对非流式有
        ~100s 硬限（524/504），流式分块让代理计时器按块重置——慢源站大输出
        不再被腰斩。任何流中失败时调用方尚未收到内容，安全窗口语义保持
        （见 chat() docstring）。
        """
        if stream:
            return LLMRouter._post_stream(url, headers, payload, timeout)
        from camty.modules import http_fp

        body = json.dumps(payload).encode("utf-8")
        out = http_fp.fetch(url, method="POST", headers={"Content-Type": "application/json", **headers},
                            body=body, timeout=timeout)
        if out is not None:
            text, status = out
            if status == 200:
                return json.loads(text)
            raise LLMError(f"HTTP {status}: {str(text)[:500]}")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", **headers},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:500]
            raise LLMError(f"HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise LLMError(f"网络错误: {exc.reason}") from exc
        except TimeoutError as exc:
            raise LLMError(f"LLM 请求超时（>{timeout:.0f}s）") from exc

    @staticmethod
    def _iter_sse(url: str, headers: dict, payload: dict, timeout: float = 300.0):
        """统一 SSE 读取器：按 SSE 帧缓冲，产出每个事件的 data 字符串（含 [DONE]）。

        - 单次读超时 min(95s, timeout)：CF 代理无分块 ~100s 必断，95s 先行以网络
          错误形态暴露（→ 瞬态 → 换候选）；总耗时上限 timeout。
        - 多行 data: 以换行拼接；":" 注释与 event:/id: 等字段忽略；空行分帧。
          为兼容逐行代替空行分帧的网关，若缓冲已是完整 JSON 对象或 [DONE] 也立即产出。
        - HTTP/网络/超时/流中异常统一转 LLMError（消息语义与 _post_stream 既有约
          定一致；HTTPError/URLError/TimeoutError 优先保留更具体消息）。
        - 上游忽略 stream:true 返回 application/json 时抛 _NonSSEError，供协议流式
          函数回退到非流式解析。
        """
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", **_STREAM_HEADERS, **headers},
        )
        deadline = time.monotonic() + timeout
        read_timeout = min(timeout, 95.0)
        pending: list[str] = []

        def flush():
            if not pending:
                return None
            data = "\n".join(pending)
            pending.clear()
            return data

        def is_complete(data: str) -> bool:
            if data.strip() == "[DONE]":
                return True
            try:
                json.loads(data)
                return True
            except ValueError:
                return False

        try:
            with urllib.request.urlopen(req, timeout=read_timeout) as resp:
                content_type = ""
                resp_headers = getattr(resp, "headers", None)
                if resp_headers is not None:
                    try:
                        content_type = resp_headers.get("Content-Type", "") or ""
                    except Exception:
                        content_type = ""
                low_ct = content_type.lower()
                if "application/json" in low_ct or "text/json" in low_ct:
                    raw = b""
                    read = getattr(resp, "read", None)
                    if callable(read):
                        try:
                            raw = read()
                        except Exception:
                            raw = b""
                    if isinstance(raw, bytes):
                        text = raw.decode("utf-8", "replace")
                    else:
                        text = str(raw or "")
                    raise _NonSSEError(text, content_type)
                for raw_line in resp:
                    if time.monotonic() > deadline:
                        raise LLMError(f"LLM 流式请求超时（>{timeout:.0f}s）")
                    if isinstance(raw_line, bytes):
                        line = raw_line.decode("utf-8", "replace")
                    else:
                        line = str(raw_line)
                    line = line.rstrip("\r\n")
                    if not line.strip():
                        data = flush()
                        if data is not None:
                            yield data
                        continue
                    if line.startswith(":"):
                        continue
                    if line.startswith("data:"):
                        value = line[5:]
                        if value.startswith(" "):
                            value = value[1:]
                        pending.append(value)
                        if pending and is_complete("\n".join(pending)):
                            data = flush()
                            if data is not None:
                                yield data
                        continue
                    stripped = line.strip()
                    if stripped.startswith("{") and not pending:
                        # 上游未按 SSE 返回且无 Content-Type 头（网关忽略 stream:true）
                        rest = ""
                        read = getattr(resp, "read", None)
                        if callable(read):
                            try:
                                more = read()
                                if isinstance(more, bytes):
                                    rest = more.decode("utf-8", "replace")
                                elif more:
                                    rest = str(more)
                            except Exception:
                                rest = ""
                        raise _NonSSEError(stripped + rest, content_type)
                    # event:/id:/retry: 等字段忽略
                data = flush()
                if data is not None:
                    yield data
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:500]
            raise LLMError(f"HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise LLMError(f"网络错误: {exc.reason}") from exc
        except TimeoutError as exc:
            raise LLMError(f"LLM 流式请求超时（>{read_timeout:.0f}s 无分块）") from exc
        except http.client.HTTPException as exc:
            raise LLMError(f"流式响应中断: {exc}") from exc
        except OSError as exc:
            raise LLMError(f"网络错误: {exc}") from exc

    @staticmethod
    def _post_stream(url: str, headers: dict, payload: dict, timeout: float = 300.0) -> dict:
        """openai 协议 SSE 流式 POST：分块累积为完整响应。只走 urllib（无指纹层，带真实 UA）。

        - data: [DONE] 或任一 choice.finish_reason 视为流正常结束；两者都没见到就
          判定流被提前掐断，抛 LLMError（防半截内容当完整响应返回）。
        - terminal_seen（见到 finish_reason）后不再累加正文/工具增量，但仍捕获
          usage（OpenAI include_usage 的 usage 帧在 finish_reason 之后）。
        - error 为真值时抛出（error:null 是正常的兼容网关帧）；畸形帧安全跳过。
        - 上游忽略 stream 返回 application/json 时回退非流式解析。
        """
        payload = {**payload, "stream": True}
        try:
            return LLMRouter._assemble_openai_stream(url, headers, payload, timeout)
        except _NonSSEError as exc:
            try:
                body = json.loads(exc.body)
            except ValueError as parse_exc:
                raise LLMError(
                    f"上游未按 SSE 返回（非流式 JSON 解析失败）: {exc.body[:200]}") from parse_exc
            if not isinstance(body, dict):
                raise LLMError(
                    f"上游未按 SSE 返回（非流式响应非对象）: {exc.body[:200]}")
            if body.get("error"):
                raise LLMError(f"上游错误: {str(body['error'])[:300]}")
            return body

    @staticmethod
    def _assemble_openai_stream(url: str, headers: dict, payload: dict,
                                timeout: float = 300.0) -> dict:
        content_parts: list[str] = []
        tool_calls: dict[int, dict] = {}
        usage: dict = {}
        saw_done = False
        saw_finish = False
        terminal_seen = False
        for data in LLMRouter._iter_sse(url, headers, payload, timeout):
            if data == "[DONE]":
                saw_done = True
                break
            try:
                chunk = json.loads(data)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(chunk, dict):
                continue
            err = chunk.get("error")
            if err:
                raise LLMError(f"上游流式错误: {str(err)[:300]}")
            if chunk.get("usage") is not None:
                _apply_stream_usage(usage, chunk.get("usage"))
            choices = chunk.get("choices")
            if not isinstance(choices, list) or not choices:
                continue
            valid_choices = [c for c in choices if isinstance(c, dict)]
            if not valid_choices:
                continue
            finish_this_chunk = False
            for choice in valid_choices:
                if choice.get("finish_reason"):
                    saw_finish = True
                    finish_this_chunk = True
            # 只取 choice index 0 的正文/工具增量；多 choice 交错时其它 index 忽略
            primary = None
            for choice in valid_choices:
                idx = choice.get("index")
                if idx is None or _opt_int(idx) == 0:
                    primary = choice
                    break
            if primary is None:
                primary = valid_choices[0]
            if not terminal_seen:
                delta = primary.get("delta")
                if isinstance(delta, dict):
                    content = delta.get("content")
                    if isinstance(content, str) and content:
                        content_parts.append(content)
                    raw_tool_calls = delta.get("tool_calls")
                    if isinstance(raw_tool_calls, list):
                        for pos, tc in enumerate(raw_tool_calls):
                            if not isinstance(tc, dict):
                                continue
                            index = _safe_int(tc.get("index"), -1)
                            if index < 0:
                                index = pos
                            slot = tool_calls.setdefault(
                                index, {"id": "", "name": "", "arguments": ""})
                            tc_id = tc.get("id")
                            if isinstance(tc_id, str) and tc_id:
                                slot["id"] = tc_id
                            fn = tc.get("function")
                            if not isinstance(fn, dict):
                                fn = {}
                            name = fn.get("name")
                            if isinstance(name, str) and name:
                                slot["name"] = name
                            arguments = fn.get("arguments")
                            if isinstance(arguments, str) and arguments:
                                slot["arguments"] += arguments
            if finish_this_chunk:
                terminal_seen = True
        if not (saw_done or saw_finish):
            raise LLMError("流式响应不完整：未收到 [DONE] 或 finish_reason（可能被提前掐断）")
        message: dict = {"content": "".join(content_parts)}
        if tool_calls:
            message["tool_calls"] = [
                {"id": slot["id"], "type": "function",
                 "function": {"name": slot["name"], "arguments": slot["arguments"]}}
                for _, slot in sorted(tool_calls.items())
            ]
        return {"choices": [{"message": message}], "usage": usage}

    def _chat_openai(self, cfg: ProviderConfig, model: str, messages: list[dict], tools: list[dict] | None, timeout: float = 300.0) -> dict:
        payload: dict = {"model": model, "messages": [self._to_openai_msg(m) for m in messages]}
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if not LLM_STREAM:
            payload["stream"] = False
        body = self._post(
            cfg.base_url + "/chat/completions",
            {"Authorization": f"Bearer {cfg.api_key}"},
            payload,
            timeout,
            stream=LLM_STREAM,
        )
        msg = body["choices"][0]["message"]
        tool_calls = [
            {
                "id": tc.get("id", ""),
                "name": tc.get("function", {}).get("name", ""),
                "arguments": _parse_tool_arguments(tc.get("function", {}).get("arguments")),
            }
            for tc in msg.get("tool_calls") or []
        ]
        return {"content": msg.get("content") or "", "tool_calls": tool_calls,
                "usage": self._norm_usage_openai(body)}

    def _chat_anthropic(self, cfg: ProviderConfig, model: str, messages: list[dict], tools: list[dict] | None, timeout: float = 300.0) -> dict:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        payload: dict = {
            "model": model,
            "max_tokens": 4096,
            "messages": self._to_anthropic_msgs([m for m in messages if m["role"] != "system"]),
        }
        if system:
            payload["system"] = system
        if tools:
            payload["tools"] = [
                {
                    "name": t["function"]["name"],
                    "description": t["function"].get("description", ""),
                    "input_schema": t["function"].get("parameters", {"type": "object"}),
                }
                for t in tools
            ]
        headers = {"x-api-key": cfg.api_key, "anthropic-version": "2023-06-01"}
        if LLM_STREAM:
            return self._chat_anthropic_stream(
                cfg.base_url + "/messages", headers, payload, timeout)
        body = self._post(
            cfg.base_url + "/messages",
            headers,
            payload,
            timeout,
        )
        content, tool_calls = "", []
        for block in body.get("content", []):
            if not isinstance(block, dict):
                continue
            if block["type"] == "text":
                content += block.get("text") or ""
            elif block["type"] == "tool_use":
                tool_calls.append({
                    "id": block.get("id", ""),
                    "name": block.get("name", ""),
                    "arguments": _parse_tool_arguments(block.get("input")),
                })
        return {"content": content, "tool_calls": tool_calls,
                "usage": self._norm_usage_anthropic(body)}

    @staticmethod
    def _chat_anthropic_stream(url: str, headers: dict, payload: dict,
                               timeout: float = 300.0) -> dict:
        """Anthropic messages SSE 流式路径（LLM_STREAM 开时）。返回与非流式同构。"""
        payload = {**payload, "stream": True}
        try:
            return LLMRouter._assemble_anthropic_stream(url, headers, payload, timeout)
        except _NonSSEError as exc:
            try:
                body = json.loads(exc.body)
            except ValueError as parse_exc:
                raise LLMError(
                    f"上游未按 SSE 返回（非流式 JSON 解析失败）: {exc.body[:200]}") from parse_exc
            if not isinstance(body, dict):
                raise LLMError(
                    f"上游未按 SSE 返回（非流式响应非对象）: {exc.body[:200]}")
            if body.get("error"):
                raise LLMError(f"上游错误: {str(body['error'])[:300]}")
            content, tool_calls = "", []
            blocks_content = body.get("content")
            if isinstance(blocks_content, list):
                for block in blocks_content:
                    if not isinstance(block, dict):
                        continue
                    if block.get("type") == "text":
                        content += block.get("text") or ""
                    elif block.get("type") == "tool_use":
                        tool_calls.append({
                            "id": block.get("id", ""),
                            "name": block.get("name", ""),
                            "arguments": _parse_tool_arguments(block.get("input")),
                        })
            usage: dict = {}
            _apply_stream_usage(usage, body.get("usage"))
            return {"content": content, "tool_calls": tool_calls, "usage": usage}

    @staticmethod
    def _assemble_anthropic_stream(url: str, headers: dict, payload: dict,
                                   timeout: float = 300.0) -> dict:
        content_parts: list[str] = []
        # content_block index -> 工具调用槽位（Anthropic 的 tool_use 按块索引）
        blocks: dict[int, dict] = {}
        usage: dict = {}
        saw_stop = False
        for data in LLMRouter._iter_sse(url, headers, payload, timeout):
            if data == "[DONE]":
                continue
            try:
                event = json.loads(data)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(event, dict):
                continue
            etype = event.get("type")
            if etype == "error":
                detail = event.get("error", event)
                raise LLMError(f"上游流式错误: {str(detail)[:300]}")
            if etype == "message_start":
                message = event.get("message")
                if isinstance(message, dict):
                    _apply_stream_usage(usage, message.get("usage"))
            elif etype == "content_block_start":
                index = _safe_int(event.get("index"), 0)
                block = event.get("content_block")
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use":
                    slot = blocks.setdefault(index, {"id": "", "name": "", "arguments": ""})
                    if block.get("id"):
                        slot["id"] = str(block.get("id"))
                    if block.get("name"):
                        slot["name"] = str(block.get("name"))
                    raw_input = block.get("input")
                    # start 自带完整 input（部分兼容网关不再发 delta）：非空 dict
                    # 作为初始 arguments；若此前已收到 delta 则保留增量。
                    if isinstance(raw_input, dict) and raw_input and not slot["arguments"]:
                        slot["arguments"] = json.dumps(raw_input, ensure_ascii=False)
                        slot["from_start"] = True
                elif block.get("type") == "text" and block.get("text"):
                    text = block.get("text")
                    if isinstance(text, str):
                        content_parts.append(text)
            elif etype == "content_block_delta":
                index = _safe_int(event.get("index"), 0)
                delta = event.get("delta")
                if not isinstance(delta, dict):
                    continue
                dtype = delta.get("type")
                if dtype == "text_delta":
                    text = delta.get("text")
                    if isinstance(text, str) and text:
                        content_parts.append(text)
                elif dtype == "input_json_delta":
                    slot = blocks.setdefault(index, {"id": "", "name": "", "arguments": ""})
                    if slot.get("from_start"):
                        # start 的 input 只是无 delta 时的回退值；delta 才是权威增量
                        slot["arguments"] = ""
                        slot["from_start"] = False
                    partial = delta.get("partial_json")
                    if isinstance(partial, str) and partial:
                        slot["arguments"] += partial
            elif etype == "message_delta":
                _apply_stream_usage(usage, event.get("usage"))
            elif etype == "message_stop":
                saw_stop = True
                break
        if not saw_stop:
            raise LLMError("流式响应不完整：Anthropic 流未收到 message_stop（可能被提前掐断）")
        tool_calls = [
            {
                "id": slot["id"],
                "name": slot["name"],
                "arguments": _parse_tool_arguments(slot["arguments"]),
            }
            for _, slot in sorted(blocks.items())
            if slot.get("id") or slot.get("name")
        ]
        return {"content": "".join(content_parts), "tool_calls": tool_calls, "usage": usage}

    @staticmethod
    def _norm_usage_google(body: dict) -> dict:
        usage = body.get("usageMetadata") or {}
        return {"prompt_tokens": usage.get("promptTokenCount", 0),
                "completion_tokens": usage.get("candidatesTokenCount", 0)}

    @staticmethod
    def _clean_google_schema(schema):
        """Gemini functionDeclarations 只接受 OpenAPI 子集：剔除 additionalProperties/$schema 等。"""
        if isinstance(schema, list):
            return [LLMRouter._clean_google_schema(x) for x in schema]
        if not isinstance(schema, dict):
            return schema
        out = {}
        for key, value in schema.items():
            if key in ("additionalProperties", "$schema", "title", "default", "$defs", "definitions"):
                continue
            if key == "properties" and isinstance(value, dict):
                out[key] = {k: LLMRouter._clean_google_schema(v) for k, v in value.items()}
            elif key in ("items", "anyOf", "oneOf", "allOf"):
                out[key] = LLMRouter._clean_google_schema(value)
            else:
                out[key] = value
        return out

    @staticmethod
    def _to_google_contents(messages: list[dict]) -> tuple[str, list[dict]]:
        """内部消息 → (system, Gemini contents)。tool_call_id → 函数名从历史 assistant 解析。"""
        system = "\n".join(
            m["content"] for m in messages
            if m.get("role") == "system" and m.get("content"))
        id_to_name: dict[str, str] = {}
        contents: list[dict] = []
        for m in messages:
            role = m.get("role")
            if role == "system":
                continue
            if role == "assistant":
                parts = []
                if m.get("content"):
                    parts.append({"text": m["content"]})
                for tc in m.get("tool_calls") or []:
                    name = tc.get("name", "")
                    if tc.get("id"):
                        id_to_name[tc["id"]] = name
                    args = tc.get("arguments")
                    if not isinstance(args, dict):
                        args = _parse_tool_arguments(args)
                    parts.append({"functionCall": {"name": name, "args": args}})
                if parts:
                    contents.append({"role": "model", "parts": parts})
            elif role == "tool":
                name = id_to_name.get(m.get("tool_call_id", ""), m.get("name") or "tool")
                part = {"functionResponse": {
                    "name": name,
                    "response": {"content": str(m.get("content") or "")},
                }}
                if contents and contents[-1].get("role") == "user" and contents[-1].get("_fn"):
                    contents[-1]["parts"].append(part)
                else:
                    contents.append({"role": "user", "parts": [part], "_fn": True})
            else:
                contents.append({"role": "user", "parts": [{"text": m.get("content") or ""}]})
        for c in contents:
            c.pop("_fn", None)
        return system, contents

    @staticmethod
    def _parse_google_response(body: dict) -> dict:
        if isinstance(body, dict) and body.get("error"):
            raise LLMError(f"上游错误: {str(body['error'])[:300]}")
        content, tool_calls = "", []
        candidates = body.get("candidates") if isinstance(body, dict) else None
        cand = (candidates[0] if isinstance(candidates, list) and candidates
                and isinstance(candidates[0], dict) else {})
        raw_parts = ((cand.get("content") or {}).get("parts") or []) if isinstance(cand, dict) else []
        for i, part in enumerate(raw_parts):
            if not isinstance(part, dict):
                continue
            text = part.get("text")
            if isinstance(text, str):
                content += text
            fc = part.get("functionCall")
            if isinstance(fc, dict) and fc.get("name"):
                args = fc.get("args")
                if not isinstance(args, dict):
                    args = _parse_tool_arguments(args)
                tool_calls.append({"id": f"call_{i + 1}", "name": str(fc.get("name")),
                                   "arguments": args})
        return {"content": content, "tool_calls": tool_calls}

    @staticmethod
    def _google_url(cfg: ProviderConfig, model: str, stream: bool) -> str:
        base = (cfg.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        if base.endswith("/models"):
            base = base[: -len("/models")]
        action = "streamGenerateContent?alt=sse" if stream else "generateContent"
        return f"{base}/models/{model}:{action}"

    def _chat_google(self, cfg: ProviderConfig, model: str, messages: list[dict],
                     tools: list[dict] | None, timeout: float = 300.0) -> dict:
        system, contents = self._to_google_contents(messages)
        payload: dict = {"contents": contents,
                         "generationConfig": {"maxOutputTokens": 4096}}
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        if tools:
            decls = []
            for t in tools:
                fn = t.get("function", {}) if isinstance(t, dict) else {}
                decls.append({
                    "name": fn.get("name", ""),
                    "description": fn.get("description", ""),
                    "parameters": self._clean_google_schema(
                        fn.get("parameters") or {"type": "object"}),
                })
            payload["tools"] = [{"functionDeclarations": decls}]
        headers = {"x-goog-api-key": cfg.api_key}
        if LLM_STREAM:
            return self._chat_google_stream(
                self._google_url(cfg, model, True), headers, payload, timeout)
        body = self._post(self._google_url(cfg, model, False), headers, payload, timeout)
        result = self._parse_google_response(body)
        result["usage"] = self._norm_usage_google(body)
        return result

    @staticmethod
    def _chat_google_stream(url: str, headers: dict, payload: dict,
                            timeout: float = 300.0) -> dict:
        """Gemini SSE 流式路径（LLM_STREAM 开时）。返回与非流式同构。"""
        try:
            return LLMRouter._assemble_google_stream(url, headers, payload, timeout)
        except _NonSSEError as exc:
            try:
                body = json.loads(exc.body)
            except ValueError as parse_exc:
                raise LLMError(
                    f"上游未按 SSE 返回（非流式 JSON 解析失败）: {exc.body[:200]}") from parse_exc
            chunks = body if isinstance(body, list) else [body]
            content_parts: list[str] = []
            tool_calls: list[dict] = []
            usage: dict = {}
            for chunk in chunks:
                if not isinstance(chunk, dict):
                    continue
                if chunk.get("error"):
                    raise LLMError(f"上游错误: {str(chunk['error'])[:300]}")
                parsed = LLMRouter._parse_google_response(chunk)
                if parsed["content"]:
                    content_parts.append(parsed["content"])
                for tc in parsed["tool_calls"]:
                    tc["id"] = f"call_{len(tool_calls) + 1}"
                    tool_calls.append(tc)
                chunk_usage = LLMRouter._norm_usage_google(chunk)
                if chunk_usage.get("prompt_tokens") or chunk_usage.get("completion_tokens"):
                    usage = chunk_usage
            return {"content": "".join(content_parts), "tool_calls": tool_calls,
                    "usage": usage}

    @staticmethod
    def _assemble_google_stream(url: str, headers: dict, payload: dict,
                                timeout: float = 300.0) -> dict:
        content_parts: list[str] = []
        tool_calls: list[dict] = []
        usage: dict = {}
        saw_finish = False
        for data in LLMRouter._iter_sse(url, headers, payload, timeout):
            if data == "[DONE]":
                continue
            try:
                event = json.loads(data)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(event, dict):
                continue
            if event.get("error"):
                raise LLMError(f"上游流式错误: {str(event['error'])[:300]}")
            if isinstance(event.get("usageMetadata"), dict):
                usage = LLMRouter._norm_usage_google(event)
            candidates = event.get("candidates")
            if not isinstance(candidates, list):
                continue
            for cand in candidates:
                if not isinstance(cand, dict):
                    continue
                if cand.get("finishReason"):
                    saw_finish = True
                raw_parts = ((cand.get("content") or {}).get("parts") or []) \
                    if isinstance(cand.get("content"), dict) else []
                for part in raw_parts:
                    if not isinstance(part, dict):
                        continue
                    text = part.get("text")
                    if isinstance(text, str) and text:
                        content_parts.append(text)
                    fc = part.get("functionCall")
                    if isinstance(fc, dict) and fc.get("name"):
                        args = fc.get("args")
                        if not isinstance(args, dict):
                            args = _parse_tool_arguments(args)
                        tool_calls.append({"id": f"call_{len(tool_calls) + 1}",
                                           "name": str(fc.get("name")),
                                           "arguments": args})
        if not saw_finish and not content_parts and not tool_calls:
            raise LLMError("流式响应不完整：Gemini 流未收到 finishReason 且无内容（可能被提前掐断）")
        return {"content": "".join(content_parts), "tool_calls": tool_calls, "usage": usage}

    def _chat_responses(self, cfg: ProviderConfig, model: str, messages: list[dict], tools: list[dict] | None, timeout: float = 300.0) -> dict:
        payload: dict = {"model": model, "input": self._to_responses_input(messages), "stream": False}
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "name": t["function"]["name"],
                    "description": t["function"].get("description", ""),
                    "parameters": t["function"].get("parameters", {"type": "object"}),
                }
                for t in tools
            ]
        headers = {"Authorization": f"Bearer {cfg.api_key}"}
        if LLM_STREAM:
            return self._chat_responses_stream(
                cfg.base_url + "/responses", headers, payload, timeout)
        body = self._post(
            cfg.base_url + "/responses",
            headers,
            payload,
            timeout,
        )
        result = self._parse_responses_output(body)
        result["usage"] = self._norm_usage_anthropic(body)
        return result

    @staticmethod
    def _chat_responses_stream(url: str, headers: dict, payload: dict,
                               timeout: float = 300.0) -> dict:
        """OpenAI Responses SSE 流式路径（LLM_STREAM 开时）。返回与非流式同构。"""
        payload = {**payload, "stream": True}
        try:
            return LLMRouter._assemble_responses_stream(url, headers, payload, timeout)
        except _NonSSEError as exc:
            try:
                body = json.loads(exc.body)
            except ValueError as parse_exc:
                raise LLMError(
                    f"上游未按 SSE 返回（非流式 JSON 解析失败）: {exc.body[:200]}") from parse_exc
            if not isinstance(body, dict):
                raise LLMError(
                    f"上游未按 SSE 返回（非流式响应非对象）: {exc.body[:200]}")
            if body.get("error"):
                raise LLMError(f"上游错误: {str(body['error'])[:300]}")
            result = LLMRouter._parse_responses_output(body)
            result["usage"] = LLMRouter._norm_usage_anthropic(body)
            return result

    @staticmethod
    def _assemble_responses_stream(url: str, headers: dict, payload: dict,
                                   timeout: float = 300.0) -> dict:
        content_parts: list[str] = []
        # 槽位键空间统一：优先 item_id / call_id，output_index 仅兜底。
        calls: dict[object, dict] = {}
        item_keys: dict[str, object] = {}
        call_keys: dict[str, object] = {}
        index_keys: dict[int, object] = {}
        next_order = [0]

        def new_slot(key: object, output_index: int | None = None) -> dict:
            slot = {
                "id": "", "name": "", "arguments": "",
                "item_id": "",
                "output_index": output_index,
                "order": next_order[0],
            }
            next_order[0] += 1
            calls[key] = slot
            return slot

        def lookup(item_id: str = "", call_id: str = "", output_index: int | None = None):
            key = None
            if item_id and item_id in item_keys:
                key = item_keys[item_id]
            elif call_id and call_id in call_keys:
                key = call_keys[call_id]
            elif output_index is not None and output_index in index_keys:
                key = index_keys[output_index]
                existing = calls.get(key)
                # 同一 output_index 出现不同 item_id → 不复用，按 item_id 另建槽
                if (existing and item_id and existing.get("item_id")
                        and existing["item_id"] != item_id):
                    key = None
            if key is None:
                if item_id:
                    key = ("item", item_id)
                elif call_id:
                    key = ("call", call_id)
                elif output_index is not None:
                    key = ("idx", output_index)
                else:
                    key = ("anon", next_order[0])
            slot = calls.get(key)
            if slot is None:
                slot = new_slot(key, output_index)
            if item_id:
                slot["item_id"] = slot.get("item_id") or item_id
                item_keys.setdefault(item_id, key)
            if call_id:
                call_keys.setdefault(call_id, key)
            if output_index is not None:
                index_keys.setdefault(output_index, key)
                if slot.get("output_index") is None:
                    slot["output_index"] = output_index
            return key, slot

        def merge_call(item: dict, event_output_index: int | None, *,
                       overwrite: bool) -> None:
            raw_call_id = item.get("call_id")
            raw_item_id = item.get("id")
            call_id = raw_call_id if isinstance(raw_call_id, str) else ""
            item_id = raw_item_id if isinstance(raw_item_id, str) else ""
            _, slot = lookup(item_id=item_id, call_id=call_id,
                             output_index=event_output_index)
            if call_id and (not slot["id"] or slot["id"] == item_id):
                slot["id"] = call_id
            elif item_id and not slot["id"]:
                slot["id"] = item_id
            if not slot["name"] and isinstance(item.get("name"), str):
                slot["name"] = item["name"]
            raw_args = item.get("arguments")
            if isinstance(raw_args, dict):
                raw_args = json.dumps(raw_args, ensure_ascii=False)
            if not isinstance(raw_args, str) or not raw_args:
                return
            if not slot["arguments"]:
                slot["arguments"] = raw_args
                return
            if slot["arguments"] == raw_args:
                return
            if overwrite:
                # done/completed 的完整参数是权威值；但若增量已累计出合法 JSON
                # 而 done 携带的是坏 JSON/半截值，保留增量结果。
                if (_parse_tool_arguments(raw_args) or not _parse_tool_arguments(slot["arguments"])):
                    slot["arguments"] = raw_args
            elif not _parse_tool_arguments(slot["arguments"]):
                # 已完成事件里的完整参数可修复此前坏掉的增量拼接
                if _parse_tool_arguments(raw_args):
                    slot["arguments"] = raw_args

        def merge_from_output(response: dict) -> None:
            raw_items = response.get("output")
            if not isinstance(raw_items, list):
                raw_items = []
            message_text_parts: list[str] = []
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                if item.get("type") == "message":
                    blocks = item.get("content")
                    if isinstance(blocks, list):
                        for block in blocks:
                            if (isinstance(block, dict)
                                    and block.get("type") == "output_text"
                                    and isinstance(block.get("text"), str)
                                    and block.get("text")):
                                message_text_parts.append(block["text"])
                elif item.get("type") == "function_call":
                    merge_call(item, None, overwrite=False)
            if not content_parts and message_text_parts:
                content_parts.append("".join(message_text_parts))

        usage: dict = {}
        saw_completed = False
        saw_done = False
        for data in LLMRouter._iter_sse(url, headers, payload, timeout):
            if data == "[DONE]":
                saw_done = True
                break
            try:
                event = json.loads(data)
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(event, dict):
                continue
            etype = event.get("type")
            if etype in ("error", "response.failed"):
                detail = event.get("error") or event.get("response") or event
                raise LLMError(f"上游流式错误: {str(detail)[:300]}")
            if etype == "response.incomplete":
                response = event.get("response")
                detail = ""
                if isinstance(response, dict):
                    incomplete = response.get("incomplete_details")
                    if isinstance(incomplete, dict):
                        detail = str(incomplete.get("reason") or "")
                    elif incomplete:
                        detail = str(incomplete)
                suffix = f"（{detail[:120]}）" if detail else ""
                raise LLMError(
                    f"流式响应不完整：上游返回 response.incomplete{suffix}")
            if etype == "response.output_text.delta":
                delta = event.get("delta")
                if isinstance(delta, str) and delta:
                    content_parts.append(delta)
            elif etype == "response.function_call_arguments.delta":
                item_id = event.get("item_id") or ""
                call_id = event.get("call_id") or ""
                output_index = _opt_int(event.get("output_index"))
                _, slot = lookup(
                    item_id=item_id if isinstance(item_id, str) else str(item_id),
                    call_id=call_id if isinstance(call_id, str) else str(call_id),
                    output_index=output_index)
                delta = event.get("delta")
                if isinstance(delta, str) and delta:
                    slot["arguments"] += delta
            elif etype in ("response.output_item.added", "response.output_item.done"):
                item = event.get("item")
                if not isinstance(item, dict):
                    continue
                output_index = _opt_int(event.get("output_index"))
                if item.get("type") == "function_call":
                    merge_call(item, output_index, overwrite=(etype == "response.output_item.done"))
                elif item.get("type") == "message" and not content_parts:
                    blocks = item.get("content")
                    if isinstance(blocks, list):
                        for block in blocks:
                            if (isinstance(block, dict) and block.get("type") == "output_text"
                                    and isinstance(block.get("text"), str) and block.get("text")):
                                content_parts.append(block["text"])
            elif etype == "response.completed":
                saw_completed = True
                response = event.get("response")
                if not isinstance(response, dict):
                    response = {}
                _apply_stream_usage(usage, response.get("usage"))
                merge_from_output(response)
                break
        if not saw_completed:
            has_output = bool(content_parts) or any(
                slot.get("id") or slot.get("name") for slot in calls.values())
            if not (saw_done and has_output):
                raise LLMError(
                    "流式响应不完整：Responses 流未收到 response.completed（可能被提前掐断）")
        kept = [
            slot for slot in calls.values()
            if slot.get("id") or slot.get("name")
        ]
        kept.sort(key=lambda s: (
            0, s["output_index"], s["order"]) if s.get("output_index") is not None
            else (1, 0, s["order"]))
        tool_calls = [
            {
                "id": slot["id"],
                "name": slot["name"],
                "arguments": _parse_tool_arguments(slot["arguments"]),
            }
            for slot in kept
        ]
        return {"content": "".join(content_parts), "tool_calls": tool_calls, "usage": usage}

    @staticmethod
    def _to_responses_input(messages: list[dict]) -> list[dict]:
        items: list[dict] = []
        for m in messages:
            if m["role"] == "system":
                items.append({"role": "system", "content": m["content"]})
            elif m["role"] == "user":
                items.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                if m.get("content"):
                    items.append({"role": "assistant", "content": m["content"]})
                for tc in m.get("tool_calls") or []:
                    items.append(
                        {
                            "type": "function_call",
                            "call_id": tc["id"],
                            "name": tc["name"],
                            "arguments": json.dumps(tc["arguments"], ensure_ascii=False),
                        }
                    )
            elif m["role"] == "tool":
                items.append(
                    {"type": "function_call_output", "call_id": m["tool_call_id"], "output": m["content"]}
                )
        return items

    @staticmethod
    def _parse_responses_output(body: dict) -> dict:
        content, tool_calls = "", []
        raw_output = body.get("output") if isinstance(body, dict) else None
        if not isinstance(raw_output, list):
            raw_output = []
        for item in raw_output:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "message":
                blocks = item.get("content")
                if not isinstance(blocks, list):
                    continue
                for block in blocks:
                    if not isinstance(block, dict):
                        continue
                    if block.get("type") == "output_text":
                        text = block.get("text")
                        if isinstance(text, str):
                            content += text
            elif item.get("type") == "function_call":
                tool_calls.append(
                    {
                        "id": item.get("call_id") or item.get("id") or "",
                        "name": item.get("name", "") if isinstance(item.get("name"), str) else "",
                        "arguments": _parse_tool_arguments(item.get("arguments")),
                    }
                )
        return {"content": content, "tool_calls": tool_calls}

    @staticmethod
    def _to_openai_msg(m: dict) -> dict:
        if m["role"] == "assistant" and m.get("tool_calls"):
            return {
                "role": "assistant",
                "content": m.get("content") or None,
                "tool_calls": [
                    {
                        "id": tc["id"],
                        "type": "function",
                        "function": {"name": tc["name"], "arguments": json.dumps(tc["arguments"], ensure_ascii=False)},
                    }
                    for tc in m["tool_calls"]
                ],
            }
        if m["role"] == "tool":
            return {"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]}
        return {"role": m["role"], "content": m["content"]}

    @staticmethod
    def _to_anthropic_msgs(messages: list[dict]) -> list[dict]:
        out: list[dict] = []
        for m in messages:
            if m["role"] == "system":
                continue
            role = "assistant" if m["role"] == "assistant" else "user"
            if m["role"] == "assistant":
                blocks = []
                if m.get("content"):
                    blocks.append({"type": "text", "text": m["content"]})
                for tc in m.get("tool_calls") or []:
                    blocks.append({"type": "tool_use", "id": tc["id"], "name": tc["name"], "input": tc["arguments"]})
                out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": ""}]})
            elif m["role"] == "tool":
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list) and out[-1]["content"] and out[-1]["content"][0]["type"] == "tool_result":
                    out[-1]["content"].append(
                        {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
                    )
                else:
                    out.append({"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
                    ]})
            else:
                out.append({"role": "user", "content": m["content"]})
        return out
