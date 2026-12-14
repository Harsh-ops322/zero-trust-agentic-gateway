from collections import Counter,defaultdict, deque


ALERTED_COUNTERS = [
    "guard.unavailable", "event.input_blocked", "event.tool_denied", "event.auth_failed",
    "event.auth_unavailable", "event.budget_exhausted", "event.rate_limited",
]


class Metrics:
    def __init__(self) -> None:
        self.counters: Counter[str] = Counter({name: 0 for name in ALERTED_COUNTERS})
        self.samples : defaultdict[str, deque[float]] = defaultdict(lambda : deque(maxlen = 10_000))
    

    def inc(self,key:str,n:int = 1) -> None:
        self.counters[key] += n

    def observe(self,key:str,value:float) -> None:
        self.samples[key].append(value)


    def snapshot(self) -> dict :
        latency = {}
        for key , values in self.samples.items():
            data = sorted(values)
            latency[key] = {
                'n': len(data),
                'p50': round(data[len(data) // 2], 2),
                'p99': round(data[min(len(data) - 1, int(len(data) * 0.99))], 2),
                'max': round(data[-1], 2),
            }
        return {'counters': dict(self.counters), 'latency': latency}

    def prometheus(self) -> str:
        lines = ["# TYPE zt_events_total counter"]
        for key, value in sorted(self.counters.items()):
            lines.append(f'zt_events_total{{name="{key}"}} {value}')
        lines.append("# TYPE zt_latency summary")
        for key, stats in sorted(self.snapshot()["latency"].items()):
            lines.append(f'zt_latency{{name="{key}",quantile="0.5"}} {stats["p50"]}')
            lines.append(f'zt_latency{{name="{key}",quantile="0.99"}} {stats["p99"]}')
            lines.append(f'zt_latency_count{{name="{key}"}} {stats["n"]}')
        return "\n".join(lines) + "\n"


metrics = Metrics()

