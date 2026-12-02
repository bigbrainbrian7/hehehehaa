# Pinned first real scanner image (T21). Build from the repo root:
#   podman build --network host -f docker/cisco.Dockerfile -t mcpeval-cisco:4.8.8 .
# The scan itself runs with --network none; installation happens here, outside the scan.
FROM docker.io/library/python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

RUN pip install --no-cache-dir 'cisco-ai-mcp-scanner==4.8.8'

ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    NO_COLOR=1

WORKDIR /app
COPY src/ /app/src/

USER 65534:65534
CMD ["python", "-m", "mcpeval.runner"]
