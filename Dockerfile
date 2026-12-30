FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    STATE_FILE=/data/state.json \
    LISTEN_HOST=0.0.0.0 \
    LISTEN_PORT=8095

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY config.py state.py observium_client.py alerta_client.py bridge.py poller.py incidents.py app.py ./

RUN groupadd --system appuser && useradd --system --gid appuser --home /app appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /app /data

USER appuser

EXPOSE 8095

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.getenv('LISTEN_PORT', '8095'); urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=4).read()" || exit 1

CMD ["sh", "-c", "exec uvicorn app:get_app --factory --host ${LISTEN_HOST:-0.0.0.0} --port ${LISTEN_PORT:-8095}"]
