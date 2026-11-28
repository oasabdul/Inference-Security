# syntax=docker/dockerfile:1.7
# Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t ghcr.io/oasabdul/inference-security:0.1.0 .
FROM python:3.12.7-slim-bookworm AS build

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml README.md VERSION LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir --upgrade pip build \
    && python -m build --wheel --outdir /dist

FROM python:3.12.7-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 security \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin security

COPY --from=build /dist/*.whl /tmp/
RUN python -m pip install --no-cache-dir /tmp/*.whl \
    && rm -f /tmp/*.whl \
    && mkdir -p /etc/inference-security /data \
    && chown -R 10001:10001 /etc/inference-security /data

COPY --chown=10001:10001 deploy/docker/config.container.yaml /etc/inference-security/config.yaml

USER 10001:10001
WORKDIR /app
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/health', timeout=3)"]

ENTRYPOINT ["inference-security"]
CMD ["serve", "--config", "/etc/inference-security/config.yaml", "--host", "0.0.0.0", "--port", "8443"]