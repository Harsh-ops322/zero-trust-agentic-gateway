import json
import logging
import time

from opentelemetry import trace

from .config import settings
from .metrics import metrics

_log = logging.getLogger('zt.security')
_tracer = trace.get_tracer('zt.security')


def setup_logging() -> None:
    settings.log_dir.mkdir(exist_ok = True)
    handler = logging.FileHandler(settings.log_dir / 'security.jsonl', encoding='utf-8')
    handler.setFormatter(logging.Formatter('%(message)s'))
    _log.addHandler(handler)
    _log.setLevel(logging.INFO)
    _log.propagate = False 


def setup_tracing() -> None:
    from openinference.instrumentation.langchain import LangChainInstrumentor
    from phoenix.otel import register
    provider = register(project_name='zt-gateway',endpoint=settings.phoenix_endpoint,batch= True)
    LangChainInstrumentor().instrument(tracer_provider=provider)


def security_event(kind:str,**fields) -> None:
    metrics.inc(f'event.{kind}')
    _log.info(json.dumps({'ts':time.time(),'event':kind,**fields}, default=str))
    with _tracer.start_as_current_span(f'security.{kind}') as span:
        span.set_attributes({f'zt.{k}':str(v) for k, v in fields.items()})