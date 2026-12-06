# Cache-Control Analyzer -- container image
#
# Build:  docker build -t cache-control-analyzer .
# Run:    docker run --rm cache-control-analyzer analyze --response /app/examples/raw_response_sensitive.txt
# API:    docker run --rm -p 8788:8788 cache-control-analyzer serve --host 0.0.0.0 --api-key-env CCA_API_KEY
#
# The image runs as a non-root user and contains no build tooling.
FROM python:3.12-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY cache_analyzer ./cache_analyzer
RUN python -m pip install --upgrade pip build \
    && python -m build --wheel --outdir /dist \
    && python -m pip install --prefix /install /dist/*.whl "flask>=3,<4" "PyYAML>=6,<7" "cryptography>=42"


FROM python:3.12-slim

LABEL org.opencontainers.image.title="Cache-Control Analyzer" \
      org.opencontainers.image.description="Defensive, passive HTTP caching security analysis" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/mrdineshpathro-dot/CacheScope"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CCA_OUTPUT_DIR=/data

COPY --from=builder /install /usr/local
COPY examples /app/examples
COPY policies /app/policies
COPY main.py /app/main.py

RUN useradd --create-home --uid 10001 analyzer \
    && mkdir -p /data \
    && chown -R analyzer:analyzer /data /app

USER analyzer
WORKDIR /app
VOLUME ["/data"]
EXPOSE 8787 8788

HEALTHCHECK --interval=60s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-m", "cache_analyzer.cli", "selftest"]

ENTRYPOINT ["python", "-m", "cache_analyzer.cli"]
CMD ["--help"]
