FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app

# Il servizio gira senza privilegi; root serve solo all'avvio per i volumi esistenti.
RUN useradd --system --uid 10001 --no-create-home app && mkdir -p /data && chown app /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3)" || exit 1
CMD ["sh", "-c", "chown -R app /data && exec setpriv --reuid=app --regid=nogroup --clear-groups uvicorn app.main:app --host 0.0.0.0 --port 8001"]
