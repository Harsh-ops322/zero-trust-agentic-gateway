import asyncio
import time
from dataclasses import dataclass


import httpx

from ..config import settings
from ..metrics import metrics
from ..telemetry import security_event
from . import heuristics , llama_guard, prompt_guard


@dataclass(frozen=True)
class Verdict:
    blocked : bool
    reason: str | None = None


class GuardPipeline:
    def __init__(self) -> None:
        self.http = httpx.AsyncClient()

    async def close(self) -> None:
        await self.http.aclose()

    async def _layers(self , text : str, trusted : bool) -> str | None:
        if reason := heuristics.scan(text, trusted):
            return reason
        if settings.enable_prompt_guard and (reason := await asyncio.to_thread(prompt_guard.check, text)):
            return reason
        if settings.enable_llama_guard:
            return await llama_guard.check(text, self.http)
        return None

    async def scan(self , text:str,source:str) -> Verdict:
        start = time.perf_counter()
        try :
            reason = await self._layers(text, trusted = source == 'user')
        except Exception as exc:
            reason = f'guard_unavailable:{type(exc).__name__}'
        metrics.observe(f'guard_ms.{source.split(':')[0]}', (time.perf_counter() - start) * 1000)
        if reason:
            security_event('input_blocked', source = source, reason= reason, preview = text[:200])
            return Verdict(True , reason)
        return Verdict(False)
