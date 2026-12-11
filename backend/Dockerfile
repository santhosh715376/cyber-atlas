# Production FastAPI Backend Container
# Note: Ollama runs on the host GPU/CPU service or optional Compose 'ollama' profile,
# and host Nmap execution remains modular via mounted/authorized vantage configuration.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Create unprivileged service user
RUN groupadd --system cyberatlas && useradd --system --gid cyberatlas --create-home cyberatlas

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.txt

COPY app /app/app

# Default artifact directories stored under /app/datasets (bind-mounted in production compose)
RUN mkdir -p /app/datasets/scans /app/datasets/analyses /app/datasets/reasoning /app/datasets/reasoning_jobs /app/datasets/graphs /app/datasets/cache && \
    chown -R cyberatlas:cyberatlas /app

USER cyberatlas

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
  CMD python -c "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3); exit(0 if r.status == 200 else 1)"

# Single worker preserves in-process AsyncIO job concurrency semaphore and startup crash recovery
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
