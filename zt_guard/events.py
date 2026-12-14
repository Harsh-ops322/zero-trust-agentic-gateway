from collections.abc import Callable

from .masking import mask_value
from .metrics import metrics

EventSink = Callable[[str, dict], None]

_sinks: list[EventSink] = []


def add_event_sink(sink: EventSink) -> None:
    if sink not in _sinks:
        _sinks.append(sink)


def remove_event_sink(sink: EventSink) -> None:
    if sink in _sinks:
        _sinks.remove(sink)


def security_event(kind: str, **fields) -> None:
    metrics.inc(f"event.{kind}")
    masked = mask_value(fields)
    for sink in list(_sinks):
        try:
            sink(kind, masked)
        except Exception:
            metrics.inc("event_sink.failed")
