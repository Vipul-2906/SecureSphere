# Provision runtime dependencies before the final image is assembled offline.
# Application code is supplied only from the verified, signed wheel at Stage 6.
FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
COPY backend/requirements.txt /tmp/requirements.txt
RUN apk upgrade --no-cache \
    && python -m pip install --no-cache-dir pip==26.3 \
    && python -m pip install --no-cache-dir -r /tmp/requirements.txt \
    && python -m pip uninstall --yes setuptools wheel pip \
    && python -c "import importlib.util; assert all(importlib.util.find_spec(p) is None for p in ('pip', 'setuptools', 'pkg_resources', 'wheel'))" \
    && rm /tmp/requirements.txt \
    && rm -rf /usr/local/lib/python3.12/ensurepip \
    && addgroup -g 10001 appuser \
    && adduser -D -u 10001 -G appuser appuser
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
WORKDIR /opt/securesphere/python
ENTRYPOINT ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
