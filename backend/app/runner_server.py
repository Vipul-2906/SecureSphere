"""Start the trusted runner with mandatory client certificate verification."""
import argparse
from pathlib import Path
import ssl
import uvicorn
from app.runner import runner_token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--certificate', type=Path, default=Path('/runner-tls/server.crt'))
    parser.add_argument('--private-key', type=Path, default=Path('/runner-tls/server.key'))
    parser.add_argument('--client-ca', type=Path, default=Path('/runner-tls/ca.crt'))
    parser.add_argument('--port', type=int, default=8445)
    args = parser.parse_args()
    runner_token()
    for path in (args.certificate, args.private_key, args.client_ca):
        if not path.is_absolute() or not path.is_file():
            parser.error('Absolute TLS certificate/key/CA files are required.')
    uvicorn.run('app.runner:app', host='0.0.0.0', port=args.port,
        ssl_certfile=str(args.certificate), ssl_keyfile=str(args.private_key), ssl_ca_certs=str(args.client_ca),
        ssl_cert_reqs=ssl.CERT_REQUIRED, proxy_headers=False, access_log=False)


if __name__ == '__main__':
    main()
