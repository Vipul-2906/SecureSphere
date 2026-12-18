# Provision.py first builds the project's unchanged, pinned runtime/Dockerfile.
# This evaluation-only tag never replaces the existing application's image tag.
ARG RUNTIME_BASE=securesphere-evaluation-runtime-base:1.0.0
FROM ${RUNTIME_BASE}
LABEL securesphere.evaluation="true" securesphere.evaluation.fixture="clean-runtime"
