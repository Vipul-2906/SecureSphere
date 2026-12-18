"""mTLS-only Falco event collector. Start with python -m app.runtime_server."""
import json

from fastapi import Depends, FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.db.dependencies import get_db_session
from app.services.deployment_verifier import configured_policy
from app.services.runtime_verifier import (get_runtime_config, ingest_runtime_alert,
    RuntimeAlertRejected, record_rejected_alert)

app = FastAPI(title="SecureSphere runtime collector", version="1.0.0", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/healthz")
def health():
    return {"status": "ok", "version": "1.0.0", "sensor_coverage": "not_assessed"}


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


@app.post("/events")
async def events(request: Request, session: Session = Depends(get_db_session)):
    # runtime_server enforces CERT_REQUIRED and disables forwarded-scheme headers.
    if request.scope.get("scheme") != "https":
        raise HTTPException(403, "Runtime collection requires the dedicated mTLS server.")
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > 128 * 1024:
            raise HTTPException(413, "Falco event exceeds 128 KiB.")
    try:
        def invalid_constant(value): raise ValueError("invalid JSON constant")
        alert = json.loads(data, object_pairs_hook=_unique_pairs, parse_constant=invalid_constant)
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid Falco JSON event.")
    try:
        config, policy = get_runtime_config(), configured_policy()
        return await run_in_threadpool(ingest_runtime_alert, session, alert, config=config, policy=policy)
    except RuntimeAlertRejected as exc:
        try:
            await run_in_threadpool(record_rejected_alert, session, alert, exc)
        except Exception as failure:
            raise HTTPException(503, "Runtime rejection audit could not be persisted.") from failure
        raise HTTPException(422, "Falco alert could not be correlated; audit fingerprint retained.") from exc
    except Exception as exc:
        raise HTTPException(503, "Runtime correlation or persistence is unavailable.") from exc
