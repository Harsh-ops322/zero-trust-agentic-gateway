from zt_guard.limits import RateLimiter, TokenBudget


class Clock:
    def __init__(self, now=0.0):
        self.now = now

    def __call__(self):
        return self.now


def test_rate_limit_blocks_after_limit_and_reports_wait():
    clock = Clock()
    limiter = RateLimiter(2, window_s=60, clock=clock)
    assert limiter.check("u") is None
    assert limiter.check("u") is None
    clock.now = 10
    assert limiter.check("u") == 50


def test_rate_limit_recovers_after_window():
    clock = Clock()
    limiter = RateLimiter(1, window_s=60, clock=clock)
    assert limiter.check("u") is None
    assert limiter.check("u") is not None
    clock.now = 61
    assert limiter.check("u") is None


def test_rate_limit_is_per_user():
    limiter = RateLimiter(1, clock=Clock())
    assert limiter.check("a") is None
    assert limiter.check("b") is None
    assert limiter.check("a") is not None


def test_rate_limit_zero_means_off():
    limiter = RateLimiter(0, clock=Clock())
    assert all(limiter.check("u") is None for _ in range(1000))


def test_budget_exhausts_and_resets_at_midnight_utc():
    clock = Clock(86_400 * 10 + 100)
    budget = TokenBudget(1000, clock=clock)
    budget.record("u", 600)
    assert not budget.exhausted("u")
    budget.record("u", 600)
    assert budget.exhausted("u")
    assert not budget.exhausted("other")
    assert budget.seconds_until_reset() == 86_400 - 100
    clock.now = 86_400 * 11 + 1
    assert not budget.exhausted("u")
    assert budget.spent("u") == 0


def test_budget_zero_means_unlimited():
    budget = TokenBudget(0, clock=Clock())
    budget.record("u", 10**9)
    assert not budget.exhausted("u")
