# The only image that talks to Docker, and only through the socket proxy (docker-compose.yml: docker-proxy).
FROM docker:27-cli AS dockercli

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    TEST_LAUNCHER=1

WORKDIR /app

# Permit verification, policy check and the HTTP service. No pytest here: tests run in their own container.
RUN python -m pip install --no-cache-dir \
    "fastapi==0.162.0" \
    "uvicorn==0.54.0" \
    "pydantic==2.14.2" \
    "PyYAML>=6,<7" \
    "cryptography==50.0.2" \
    "rfc8785==0.1.4" \
    "casbin>=1.43.0"

# The Docker client only; the daemon is reached over DOCKER_HOST, never through a mounted socket.
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker

# An empty volume takes the owner of the directory it is first mounted on, so the shared directories have the
# same owners here as in the keygen (10001) and Executor (10002) images.
RUN useradd --uid 10003 --create-home --shell /usr/sbin/nologin launcheruser \
    && mkdir -p /app/state /app/verifier /workspace \
    && chown launcheruser:launcheruser /app/state \
    && chown 10001:10001 /app/verifier \
    && chown 10002:10002 /workspace

# Application code and trusted configuration; the workspace is mounted read-only at run time.
COPY src/ /app/src/
COPY configs/test_profiles.yaml /app/configs/test_profiles.yaml
COPY configs/casbin_model.conf configs/casbin_policy.csv configs/critical_files.yaml /app/configs/

USER launcheruser

CMD ["uvicorn", "secure_agent.execution.test_launcher:create_compose_launcher", "--factory", "--host", "0.0.0.0", "--port", "8002", "--no-access-log"]
