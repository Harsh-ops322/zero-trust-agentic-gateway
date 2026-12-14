import json
import logging
import time

from opentelemetry import trace
from zt_guard import add_event_sink

from .config import settings

_log = logging.getLogger('zt.security')
_tracer = trace.get_tracer('zt.security')


def log_sink(kind: str, fields: dict) -> None:
    _log.info(json.dumps({'ts': time.time(), 'event': kind, **fields}, default=str))


def span_sink(kind: str, fields: dict) -> None:
    with _tracer.start_as_current_span(f'security.{kind}') as span:
        span.set_attributes({f'zt.{k}': str(v) for k, v in fields.items()})


def setup_logging() -> None:
    settings.log_dir.mkdir(exist_ok = True)
    handler = logging.FileHandler(settings.log_dir / 'security.jsonl', encoding='utf-8')
    handler.setFormatter(logging.Formatter('%(message)s'))
    _log.addHandler(handler)
    _log.setLevel(logging.INFO)
    _log.propagate = False
    add_event_sink(log_sink)
    add_event_sink(span_sink)


def setup_tracing() -> None:
    from openinference.instrumentation.langchain import LangChainInstrumentor
    from phoenix.otel import register
    provider = register(project_name='zt-gateway',endpoint=settings.phoenix_endpoint,batch= True)
    LangChainInstrumentor().instrument(tracer_provider=provider)
