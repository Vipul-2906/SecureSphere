# Controlled image-only vulnerability: actual Django 2.2 wheel files.
# The package is copied for static image scanning; its code is not executed.
ARG RUNTIME_BASE=securesphere-evaluation-runtime:1.0.0
FROM ${RUNTIME_BASE}
USER 0:0
RUN python -I -c "from pathlib import Path; import shutil,sysconfig; root=Path(sysconfig.get_paths()['purelib']); [shutil.rmtree(p) for p in root.iterdir() if p.is_dir() and (p.name == 'django' or p.name.lower().startswith('django-'))]"
COPY runtime-packages/ /usr/local/lib/python3.12/site-packages/
LABEL securesphere.evaluation="true" securesphere.evaluation.fixture="vulnerable-runtime"
USER 10001:10001
