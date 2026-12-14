# syntax=docker/dockerfile:1
# WebShield SOC - detection & response CLI
# Multi-arch friendly, non-root, no runtime dependencies beyond the stdlib.

FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

LABEL org.opencontainers.image.title="webshield-soc" \
      org.opencontainers.image.description="Web app attack detection, WAF rules, SIEM correlations and SOAR playbook" \
      org.opencontainers.image.source="https://github.com/QuintonMcReynolds/webshield-soc" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

# Test stage: build fails if the unit tests fail
FROM base AS test
COPY requirements-dev.txt requirements.txt ./
RUN pip install --no-cache-dir pytest
COPY . .
RUN pytest -q

# Runtime stage
FROM base AS runtime
ARG INSTALL_BOTO3=true
RUN if [ "$INSTALL_BOTO3" = "true" ]; then pip install --no-cache-dir "boto3>=1.34"; fi
COPY webshield/ webshield/
COPY data/ data/
RUN useradd --create-home --uid 10001 webshield \
 && mkdir -p /app/output && chown -R webshield /app/output
USER webshield

ENTRYPOINT ["python", "-m", "webshield"]
# Default: full demo (simulate is baked into data/sample_access.log)
CMD ["run", "-i", "data/sample_access.log"]
