"""Start the dedicated collector with mandatory TLS client-certificate validation."""
import argparse
from pathlib import Path
import ssl

import uvicorn

from app.db.session import get_database_url
from app.services.deployment_verifier import configured_policy
from app.services.runtime_verifier import get_runtime_config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--certificate", type=Path, default=Path("/tls/tls.crt"))
    parser.add_argument("--private-key", type=Path, default=Path("/tls/tls.key"))
    parser.add_argument("--client-ca", type=Path, default=Path("/tls/ca.crt"))
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8444)
    args = parser.parse_args()
    get_runtime_config()
    configured_policy()
    get_database_url()
    for path in (args.certificate, args.private_key, args.client_ca):
        if not path.is_absolute() or not path.is_file():
            parser.error("Absolute TLS certificate/key/CA files are required.")
    uvicorn.run("app.runtime:app", host=args.host, port=args.port,
        ssl_certfile=str(args.certificate), ssl_keyfile=str(args.private_key), ssl_ca_certs=str(args.client_ca),
        ssl_cert_reqs=ssl.CERT_REQUIRED, proxy_headers=False, access_log=False)


if __name__ == "__main__":
    main()
