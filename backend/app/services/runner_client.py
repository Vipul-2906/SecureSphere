"""Fixed-destination mTLS delegation; no redirects, retries or request profiles."""
import http.client
import json
import os
from pathlib import Path
import ssl
from urllib.parse import urlsplit
import re


class RunnerUnavailable(RuntimeError):
    pass


class RunnerBusy(RunnerUnavailable):
    pass


def configured_runner():
    return bool(os.environ.get('SECURESPHERE_RUNNER_URL', '').strip())


def verify_with_runner():
    connection = None
    try:
        url = urlsplit(os.environ['SECURESPHERE_RUNNER_URL'])
        if (url.scheme != 'https' or not url.hostname or url.username or url.password or url.path not in ('', '/')
                or url.query or url.fragment):
            raise ValueError('Invalid trusted runner URL')
        def file(name):
            path = Path(os.environ[name])
            if not path.is_absolute() or not path.is_file():
                raise ValueError('Absolute credential files required')
            return path
        token = file('SECURESPHERE_RUNNER_TOKEN_FILE').read_text(encoding='ascii').strip()
        if not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', token):
            raise ValueError('Invalid runner token')
        context = ssl.create_default_context(cafile=str(file('SECURESPHERE_RUNNER_CA_FILE')))
        context.load_cert_chain(str(file('SECURESPHERE_RUNNER_CERT_FILE')), str(file('SECURESPHERE_RUNNER_KEY_FILE')))
        connection = http.client.HTTPSConnection(url.hostname, url.port or 443, context=context, timeout=1800)
        connection.request('POST', '/verify', body=b'', headers={'Authorization': 'Bearer ' + token})
        response = connection.getresponse()
        if response.status == 409:
            raise RunnerBusy('A verification is already running.')
        if response.status != 200:
            raise ValueError('Runner failed')
        data = response.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024:
            raise ValueError('Runner response too large')
        result = json.loads(data)
        if (not isinstance(result, dict) or result.get('status') not in {'completed', 'failed'}
                or not re.fullmatch(r'run-[a-f0-9]{12}', result.get('pipeline_run_id', ''))
                or not isinstance(result.get('evidence'), list)):
            raise ValueError('Invalid runner response')
        return result
    except RunnerBusy:
        raise
    except Exception:
        raise RunnerUnavailable('Trusted runner is unavailable; inspect saved runs before retrying.') from None
    finally:
        if connection:
            connection.close()
