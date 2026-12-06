FROM python:3.11-slim

# Backend-built test runtime: no platform code, keys, state or project files.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN python -m pip install --no-cache-dir "pytest==9.2.0" \
    && useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin testuser
USER 10002:10002
WORKDIR /tmp
