import math
import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, limit: int, window_s: float = 60.0, clock=time.monotonic) -> None:
        self.limit = limit
        self.window_s = window_s
        self.clock = clock
        self.hits: dict[str, deque[float]] = {}
        self.lock = threading.Lock()

    def check(self, key: str) -> int | None:
        if self.limit <= 0:
            return None
        now = self.clock()
        with self.lock:
            window = self.hits.setdefault(key, deque())
            while window and now - window[0] >= self.window_s:
                window.popleft()
            if len(window) >= self.limit:
                return max(1, math.ceil(self.window_s - (now - window[0])))
            window.append(now)
            return None


class TokenBudget:
    SECONDS_PER_DAY = 86_400

    def __init__(self, daily_limit: int, clock=time.time) -> None:
        self.daily_limit = daily_limit
        self.clock = clock
        self.used: dict[str, tuple[int, int]] = {}
        self.lock = threading.Lock()

    def _today(self) -> int:
        return int(self.clock() // self.SECONDS_PER_DAY)

    def spent(self, key: str) -> int:
        day, tokens = self.used.get(key, (self._today(), 0))
        return tokens if day == self._today() else 0

    def exhausted(self, key: str) -> bool:
        return self.daily_limit > 0 and self.spent(key) >= self.daily_limit

    def record(self, key: str, tokens: int) -> None:
        if tokens <= 0:
            return
        with self.lock:
            today = self._today()
            self.used = {k: v for k, v in self.used.items() if v[0] == today}
            self.used[key] = (today, self.spent(key) + tokens)

    def seconds_until_reset(self) -> int:
        return self.SECONDS_PER_DAY - int(self.clock() % self.SECONDS_PER_DAY)
