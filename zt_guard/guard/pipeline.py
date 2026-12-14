import asyncio
import time
from dataclasses import dataclass

import httpx

from ..events import security_event
from ..metrics import metrics
from . import heuristics, llama_guard, prompt_guard


@dataclass(frozen=True)
class GuardConfig:
    enable_llama_guard: bool = False
    enable_prompt_guard: bool = False
    ollama_url: str = "http://localhost:11434"
    guard_model: str = "llama-guard3:1b"
    prompt_guard_model: str = "meta-llama/Llama-Prompt-Guard-2-86M"
    llama_guard_timeout_s: float = 60


@dataclass(frozen=True)
class Verdict:
    blocked: bool
    reason: str | None = None


class GuardPipeline:
    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()
        self.http = httpx.AsyncClient()

    async def close(self) -> None:
        await self.http.aclose()

    async def _layers(self, text: str, trusted: bool) -> str | None:
        if reason := heuristics.scan(text, trusted):
            return reason
        if self.config.enable_prompt_guard:
            reason = await asyncio.to_thread(prompt_guard.check, text, self.config.prompt_guard_model)
            if reason:
                return reason
        if self.config.enable_llama_guard:
            return await llama_guard.check(
                text, self.http, url=self.config.ollama_url, model=self.config.guard_model,
                timeout_s=self.config.llama_guard_timeout_s)
        return None

    async def scan(self, text: str, source: str) -> Verdict:
        start = time.perf_counter()
        try:
            reason = await self._layers(text, trusted=source == "user")
        except Exception as exc:
            reason = f"guard_unavailable:{type(exc).__name__}"
            metrics.inc("guard.unavailable")
        metrics.observe(f"guard_ms.{source.split(':')[0]}", (time.perf_counter() - start) * 1000)
        if reason:
            security_event("input_blocked", source=source, reason=reason, preview=text[:200])
            return Verdict(True, reason)
        return Verdict(False)
