FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The proxy needs only the standard library.
COPY docker/egress_proxy.py /app/egress_proxy.py

# Run as the same unprivileged user ID as the other services.
USER 10001

CMD ["python", "/app/egress_proxy.py"]
