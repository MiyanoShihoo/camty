"""多 provider LLM 路由。

内部消息格式（引擎内统一使用）：
  {"role": "system"|"user", "content": str}
  {"role": "assistant", "content": str, "tool_calls": [{"id", "name", "arguments": dict}]}
  {"role": "tool", "tool_call_id": str, "content": str}

由本模块转换为各 provider 的原生格式：
- openai:    Chat Completions 协议（官方 OpenAI 与全部第三方兼容端：DeepSeek/Qwen/Moonshot/vLLM/Ollama/OpenRouter…）
- responses: OpenAI Responses 原生协议（官方 /v1/responses 与第三方 responses 兼容网关）
- anthropic: Anthropic 原生 messages 协议
"""

from __future__ import annotations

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
KINDS = ("openai", "responses", "anthropic")

# 上游限流（429）治理（第七轮实录：4 workers + planner 并发把上游打爆，
# 表现为 Remote end closed / 429）。全局节流 + 429 指数退避 + 自适应间隔。
DEFAULT_LLM_MIN_INTERVAL = float(os.environ.get("CAMTY_LLM_MIN_INTERVAL", "2.0"))
LLM_429_BACKOFF = float(os.environ.get("CAMTY_LLM_429_BACKOFF", "20.0"))
LLM_429_RETRIES = int(os.environ.get("CAMTY_LLM_429_RETRIES", "2"))
MAX_LLM_INTERVAL = 30.0

# 熔断冷却梯（对齐 ARTEX llmpool/health.go backoff）：第 1 次熔断冷却 1 分钟、
# 第 2 次 5 分钟、之后每次 30 分钟（最后一档封顶）。
_BREAKER_LADDER = (60.0, 300.0, 1800.0)
# 瞬态失败（429/限流/网络断连）连续 N 次才熔断（health.go softTripAfter=3）；
# 硬失败（额度耗尽/401/403/404）不受此阈值约束，第一次就熔断。
_BREAKER_SOFT_TRIPS = 3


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
    kind: str  # openai | responses | anthropic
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
        - 安全窗口：_post 是一次性请求/响应（非流式、无增量交付），失败时不可能
          有部分输出已交付给调用方——任何失败都天然落在"安全窗口"内，重试/换
          候选不会重复已交付的内容。这等价于 ARTEX task_llm.go 的 commit-window
          判定（streamEventCommitsOutput）：流式协议需要一个显式判据来回答"已
          交付了没有"，非流式由构造直接满足"已交付不重放"的硬底线，故无需判定。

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
                try:
                    if cfg.kind == "anthropic":
                        result = self._chat_anthropic(cfg, model, messages, tools, timeout)
                    elif cfg.kind == "responses":
                        result = self._chat_responses(cfg, model, messages, tools, timeout)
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
                    return result
                except LLMError as exc:
                    self.usage.record(role, cfg.name, model, ok=False, error=str(exc))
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
    def _post(url: str, headers: dict, payload: dict, timeout: float = 300.0) -> dict:
        """Chrome 指纹优先（curl_cffi，过 CF 类封禁），回退 urllib。"""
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

    def _chat_openai(self, cfg: ProviderConfig, model: str, messages: list[dict], tools: list[dict] | None, timeout: float = 300.0) -> dict:
        payload: dict = {"model": model, "messages": [self._to_openai_msg(m) for m in messages], "stream": False}
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        body = self._post(
            cfg.base_url + "/chat/completions",
            {"Authorization": f"Bearer {cfg.api_key}"},
            payload,
            timeout,
        )
        msg = body["choices"][0]["message"]
        tool_calls = [
            {
                "id": tc.get("id", ""),
                "name": tc["function"]["name"],
                "arguments": json.loads(tc["function"]["arguments"] or "{}"),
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
        body = self._post(
            cfg.base_url + "/messages",
            {"x-api-key": cfg.api_key, "anthropic-version": "2023-06-01"},
            payload,
            timeout,
        )
        content, tool_calls = "", []
        for block in body.get("content", []):
            if block["type"] == "text":
                content += block["text"]
            elif block["type"] == "tool_use":
                tool_calls.append({"id": block["id"], "name": block["name"], "arguments": block.get("input", {})})
        return {"content": content, "tool_calls": tool_calls,
                "usage": self._norm_usage_anthropic(body)}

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
        body = self._post(
            cfg.base_url + "/responses",
            {"Authorization": f"Bearer {cfg.api_key}"},
            payload,
            timeout,
        )
        result = self._parse_responses_output(body)
        result["usage"] = self._norm_usage_anthropic(body)
        return result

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
        for item in body.get("output", []):
            if item.get("type") == "message":
                for block in item.get("content", []):
                    if block.get("type") == "output_text":
                        content += block.get("text", "")
            elif item.get("type") == "function_call":
                tool_calls.append(
                    {
                        "id": item.get("call_id", item.get("id", "")),
                        "name": item.get("name", ""),
                        "arguments": json.loads(item.get("arguments") or "{}"),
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
