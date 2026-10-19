FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DATA_DIR=/data

# nmap for discovery/port scans. The binary gets only the raw-socket capabilities it needs,
# so the app itself runs as an unprivileged user.
RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap libcap2-bin \
    && setcap cap_net_raw,cap_net_admin+eip "$(command -v nmap)" \
    && apt-get purge -y libcap2-bin && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY alembic.ini .
COPY alembic ./alembic
COPY app ./app

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /data && chown sentinel:sentinel /data
USER sentinel
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health').status==200 else 1)"

# One worker: the scheduler and the evidence chain lock live in-process.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--proxy-headers", "--forwarded-allow-ips", "*"]
