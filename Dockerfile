FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

RUN useradd --uid 10002 --create-home --shell /usr/sbin/nologin gateway

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY zt_guard ./zt_guard
COPY app ./app
COPY scripts ./scripts
RUN python -m scripts.seed_db \
    && mkdir logs \
    && chown -R gateway:gateway logs data

USER gateway
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
