# Pinned scanner-runner image (T16). Build from the repo root:
#   podman build -f docker/runner.Dockerfile -t mcpeval-runner:phase2 .
# The base digest is the docker.io/library/python:3.12-slim manifest pinned on 2026-12-01.
FROM docker.io/library/python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY src/ /app/src/

USER 65534:65534
CMD ["python", "-m", "mcpeval.runner"]
