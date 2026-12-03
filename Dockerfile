# SankofaEye — production image (docs/DEPLOY.md, section B)
#
#   docker build -t sankofaeye .
#   docker run -d --name sankofaeye --env-file /srv/sankofaeye.env \
#       -v /srv/sankofaeye:/data -p 127.0.0.1:8000:8000 sankofaeye
#
# .env is never copied into the image (.dockerignore); pass settings with --env-file.

# ── subfinder (Go binary) ─────────────────────────────────────
FROM golang:1.23-bookworm AS subfinder
ARG SUBFINDER_VERSION=v2.6.7
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}

# ── app ───────────────────────────────────────────────────────
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    DATA_DIR=/data \
    BIND=0.0.0.0:8000

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

COPY --from=subfinder /go/bin/subfinder /usr/local/bin/subfinder

WORKDIR /app
COPY requirements.txt requirements.lock.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
 && pip install --no-cache-dir "$(grep -E '^theHarvester @' requirements.lock.txt)"

COPY . .

RUN useradd --create-home --uid 10001 sankofa \
 && mkdir -p /data && chown -R sankofa:sankofa /data /app
USER sankofa

VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1

# BIND=0.0.0.0 inside the container only; publish the port on 127.0.0.1 on the host
# (or behind Caddy) — see docs/DEPLOY.md.
CMD ["gunicorn", "-c", "gunicorn.conf.py"]
