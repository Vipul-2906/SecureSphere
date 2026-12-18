"""Identity and configuration for the hosted assessment profile."""

import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlsplit

from fastapi import HTTPException


def secret_file(variable):
    path = Path(os.environ[variable])
    with path.open('rb') as file:
        value = file.read(257).strip()
    if not re.fullmatch(rb'[A-Za-z0-9_-]{43,128}', value):
        raise RuntimeError(f'Invalid secret file for {variable}')
    return value.decode('ascii')


def https_url(value, *, origin=False):
    parsed = urlsplit(value)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
            or parsed.query or parsed.fragment or (origin and parsed.path)):
        raise ValueError('Configure an HTTPS URL without credentials, a query or a fragment.')
    return value


@dataclass(frozen=True)
class HostedSettings:
    origin: str
    issuer: str
    audience: str
    ingress_secret: str
    worker_secret: str
    organization_queue_limit: int = 5
    daily_limit: int = 25
    global_queue_limit: int = 150

    @classmethod
    def load(cls):
        result = cls(
            origin=https_url(os.environ['SECURESPHERE_HOSTED_ORIGIN'], origin=True),
            issuer=https_url(os.environ['SECURESPHERE_OIDC_ISSUER']),
            audience=os.environ['SECURESPHERE_OIDC_CLIENT_ID'],
            ingress_secret=secret_file('SECURESPHERE_INGRESS_SECRET_FILE'),
            worker_secret=secret_file('SECURESPHERE_WORKER_TOKEN_FILE'),
        )
        if not result.audience or result.ingress_secret == result.worker_secret:
            raise RuntimeError('The hosted client ID and two distinct service credentials are required.')
        return result

    def subject(self, request):
        # The private edge authenticates the OIDC session, replaces Authorization,
        # and injects this service credential. The public cannot supply either value.
        self.require_secret(request.headers.get('X-SecureSphere-Ingress'), self.ingress_secret)
        scheme, _, token = request.headers.get('Authorization', '').partition(' ')
        try:
            if scheme.lower() != 'bearer' or len(token) > 16384:
                raise ValueError
            _, payload, _ = token.split('.')
            decoded = base64.b64decode(payload + '=' * (-len(payload) % 4), altchars=b'-_', validate=True)
            claims = json.loads(decoded)
            if not isinstance(claims, dict):
                raise ValueError
            subject, aud, exp = (claims.get(name) for name in ('sub', 'aud', 'exp'))
            if (claims.get('iss') != self.issuer or aud not in (self.audience, [self.audience])
                    or not isinstance(subject, str) or not re.fullmatch(r'[\x21-\x7e]{1,255}', subject)
                    or type(exp) is not int or exp <= time.time()):
                raise ValueError
        except (ValueError, UnicodeError):
            raise HTTPException(401, 'A current sign-in is required.') from None
        return subject

    @staticmethod
    def require_secret(provided, expected):
        if not provided or not secrets.compare_digest(provided.encode(), expected.encode()):
            raise HTTPException(401, 'A service credential is required.')
