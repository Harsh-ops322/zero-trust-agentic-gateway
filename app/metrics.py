from collections import Counter,defaultdict, deque


class Metrics:
    def __init__(self) -> None:
        self.counters: Counter[str] = Counter()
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

metrics = Metrics()

