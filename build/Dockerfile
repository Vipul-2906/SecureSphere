# Provision this trusted tool image before running untrusted builds. The build
# stage uses its immutable image ID/digest and --pull=never with networking off.
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN python -m pip install --no-cache-dir build==1.3.0 setuptools==80.9.0 wheel==0.45.1 packaging==26.3 pyproject-hooks==1.2.0
USER 10001:10001
WORKDIR /work
