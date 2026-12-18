"""Bounded, non-executing assessment of a GitHub repository snapshot.

The trusted controller alone talks to Docker. Clone and analysis run as a
non-root user in separate disposable containers. Only their temporary source
volume is shared, read-only during analysis; no socket, host directories,
release keys, database credentials or caller-selected commands enter either.
"""
from __future__ import annotations

import ast
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid


class AssessmentError(RuntimeError):
    """A safe, user-facing assessment configuration or execution failure."""


class InvalidGitHubTarget(AssessmentError, ValueError):
    """An invalid caller URL/ref, distinct from operator provisioning failure."""


MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_FINDINGS = 1500
MAX_PACKAGES = 3000
MAX_FILES = 15000
MAX_SOURCE_BYTES = 128 * 1024 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN')
TOOLS = {'gitleaks': '8.30.1', 'osv-scanner': '2.7.1', 'syft': '1.57.1', 'trivy': '0.77.0'}
SOURCE = Path('/source/repository')
RESOURCE_OWNER = 'securesphere-integration'
RESOURCE_PREFIX = RESOURCE_OWNER + '-assessment-'
RESOURCE_LABEL = 'securesphere.assessment=true'
RESOURCE_OWNER_LABEL = 'securesphere.integration=' + RESOURCE_OWNER


def cleanup_stale_assessment_resources(*, now=None) -> dict:
    """Reap only our generated resources after their maximum useful lifetime.

    Used by the trusted controller at startup, never by an untrusted child.
    Docker metadata is checked before every removal; mounted volumes are not
    force-removed. Both integration ownership and assessment labels must match;
    legacy or foreign stack resources are never adopted. Unknown names,
    timestamps and IDs are skipped.
    """
    now = now or datetime.now(timezone.utc)
    result = {'containers_removed': 0, 'volumes_removed': 0, 'errors': 0}
    deadline = time.monotonic() + 20
    def command(args):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssessmentError('Stale assessment cleanup reached its time limit.')
        return _command(args, timeout=min(3, remaining), limit=65536)
    def old(metadata, field):
        try:
            created = datetime.fromisoformat(metadata[field].replace('Z', '+00:00'))
            return created.tzinfo is not None and (now - created).total_seconds() >= 25 * 60
        except (KeyError, TypeError, ValueError):
            return False
    def inspect(args):
        code, output = command(args)
        if code != 0:
            return None
        metadata = json.loads(output)
        return metadata[0] if isinstance(metadata, list) and len(metadata) == 1 and isinstance(metadata[0], dict) else None
    try:
        code, output = command(['docker', 'ps', '--all', '--filter', 'label=' + RESOURCE_LABEL,
                                '--filter', 'label=' + RESOURCE_OWNER_LABEL, '--format', '{{.ID}}'])
        if code == 0:
            for identifier in output.decode('ascii', errors='replace').splitlines()[:20]:
                if not re.fullmatch(r'[0-9a-f]{12,64}', identifier):
                    continue
                metadata = inspect(['docker', 'container', 'inspect', identifier])
                if not metadata:
                    continue
                name, full_id = metadata.get('Name', '').lstrip('/'), metadata.get('Id', '')
                labels = (metadata.get('Config') or {}).get('Labels') or {}
                if (not re.fullmatch(RESOURCE_PREFIX + r'[0-9a-f]{32}-(?:clone|scan|keeper)', name)
                        or labels.get('securesphere.assessment') != 'true'
                        or labels.get('securesphere.integration') != RESOURCE_OWNER or not old(metadata, 'Created')
                        or not re.fullmatch(r'[0-9a-f]{64}', full_id) or not full_id.startswith(identifier)):
                    continue
                status, _ = command(['docker', 'rm', '--force', full_id])
                result['containers_removed'] += int(status == 0)
        code, output = command(['docker', 'volume', 'ls', '--filter', 'label=' + RESOURCE_LABEL,
                                '--filter', 'label=' + RESOURCE_OWNER_LABEL, '--format', '{{.Name}}'])
        if code == 0:
            for name in output.decode('ascii', errors='replace').splitlines()[:20]:
                if not re.fullmatch(RESOURCE_PREFIX + r'[0-9a-f]{32}-source', name):
                    continue
                metadata = inspect(['docker', 'volume', 'inspect', name])
                labels = (metadata or {}).get('Labels') or {}
                if (not metadata or metadata.get('Name') != name or labels.get('securesphere.assessment') != 'true'
                        or labels.get('securesphere.integration') != RESOURCE_OWNER
                        or not old(metadata, 'CreatedAt')):
                    continue
                status, _ = command(['docker', 'volume', 'rm', name])
                result['volumes_removed'] += int(status == 0)
    except (AssessmentError, ValueError, UnicodeError, AttributeError):
        result['errors'] += 1
    return result


def validate_github_target(repository_url: str, ref: str | None = None) -> dict:
    """Accept one ordinary HTTPS GitHub repository URL and an optional safe ref."""
    if not isinstance(repository_url, str) or len(repository_url) > 300:
        raise InvalidGitHubTarget('Enter an HTTPS GitHub repository URL.')
    try:
        parsed = urlsplit(repository_url)
        valid = (parsed.scheme == 'https' and parsed.netloc.lower() == 'github.com'
                 and not parsed.query and not parsed.fragment and not parsed.username
                 and not parsed.password and parsed.port is None)
    except ValueError:
        valid = False
    if not valid or any(c.isspace() or ord(c) < 32 for c in repository_url):
        raise InvalidGitHubTarget('Only https://github.com/owner/repository URLs are accepted.')
    match = re.fullmatch(r'/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9_.-]{1,100})/?', parsed.path)
    if not match:
        raise InvalidGitHubTarget('Use the repository URL, without a tree, file, query or credential.')
    owner, name = match.groups()
    if name.endswith('.git'):
        name = name[:-4]
    if name in {'', '.', '..'} or owner.endswith('-'):
        raise InvalidGitHubTarget('The GitHub repository name is invalid.')
    if ref is not None:
        if (not isinstance(ref, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./-]{0,199}', ref)
                or '..' in ref or '//' in ref or ref.endswith(('/', '.', '.lock'))
                or any(part.startswith('.') or part.endswith('.lock') for part in ref.split('/'))
                or (ref.startswith('refs/') and not ref.startswith(('refs/heads/', 'refs/tags/')))):
            raise InvalidGitHubTarget('Use a branch, tag, or commit SHA without Git options or special ref syntax.')
    return {'repository_url': f'https://github.com/{owner}/{name}.git', 'owner': owner, 'name': name, 'ref': ref}


def _text(value, limit=500):
    value = str(value or '')
    value = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', value)
    value = ''.join(c for c in value if ord(c) >= 32 or c in '\n\t')
    value = re.sub(r'(?i)(?:gh[pousr]_[a-z0-9_]{20,}|github_pat_[a-z0-9_]{20,}|AKIA[A-Z0-9]{16})', '[REDACTED]', value)
    value = re.sub(r'https?://[^\s/@]+:[^\s/@]+@', 'https://[REDACTED]@', value)
    return value[:limit]


def _relative(value):
    value = _text(value, 400).replace('\\', '/')
    for prefix in ('/source/repository/', '/source/repository', './'):
        if value.startswith(prefix):
            value = value[len(prefix):]
    if value.startswith('/') or any(part == '..' for part in value.split('/')):
        return '[unavailable]'
    return value


def _reference(value):
    value = _text(value, 500)
    try:
        parsed = urlsplit(value)
        if parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password:
            return value
    except ValueError:
        pass
    return None


def _command(command, *, timeout=120, limit=MAX_REPORT_BYTES, input_data=None, env=None, cwd=None):
    """Spool and bound both output streams; never return raw diagnostic output."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            process = subprocess.Popen(command, stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                                       stdout=out, stderr=err, env=env, cwd=cwd,
                                       start_new_session=os.name != 'nt')
        except OSError as exc:
            raise AssessmentError('A required assessment tool could not start.') from exc
        try:
            if input_data is not None:
                try:
                    process.stdin.write(input_data)
                    process.stdin.close()
                except BrokenPipeError:
                    pass
            deadline = time.monotonic() + timeout
            while process.poll() is None:
                if time.monotonic() > deadline:
                    raise AssessmentError('Assessment exceeded its time limit.')
                if os.fstat(out.fileno()).st_size > limit or os.fstat(err.fileno()).st_size > limit:
                    raise AssessmentError('Assessment output exceeded its size limit.')
                time.sleep(0.05)
            if os.fstat(out.fileno()).st_size > limit or os.fstat(err.fileno()).st_size > limit:
                raise AssessmentError('Assessment output exceeded its size limit.')
            out.seek(0)
            return process.returncode, out.read(limit + 1)
        finally:
            if process.poll() is None:
                if os.name != 'nt':
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                else:
                    process.kill()
                process.wait(timeout=10)


def _json_file(path, *, limit=None):
    limit = MAX_REPORT_BYTES if limit is None else limit
    if not path.is_file() or path.is_symlink() or path.stat().st_size > limit:
        raise AssessmentError('A scanner report is missing or exceeds the report size limit.')
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError) as exc:
        raise AssessmentError('A scanner returned an unreadable report.') from exc


def _token():
    configured = os.environ.get('SECURESPHERE_GITHUB_TOKEN_FILE')
    if not configured:
        return None
    path = Path(configured)
    if not path.is_absolute() or not path.is_file() or path.is_symlink() or path.stat().st_size > 512:
        raise AssessmentError('The operator GitHub token file is unavailable or invalid.')
    try:
        value = path.read_text(encoding='ascii').strip()
    except (OSError, UnicodeError) as exc:
        raise AssessmentError('The operator GitHub token file could not be read.') from exc
    if not re.fullmatch(r'[A-Za-z0-9_]{20,255}', value):
        raise AssessmentError('The operator GitHub token file is invalid.')
    return value


def assess_github_repository(repository_url: str, ref: str | None = None, *, progress=None) -> dict:
    """Assess a snapshot using a server-configured immutable scanner image."""
    target = validate_github_target(repository_url, ref)
    image = os.environ.get('SECURESPHERE_ASSESSMENT_IMAGE') or os.environ.get('SECURESPHERE_TRIVY_IMAGE', '')
    if not re.fullmatch(r'(?:[A-Za-z0-9][A-Za-z0-9._:/-]*@)?sha256:[a-f0-9]{64}', image):
        raise AssessmentError('Repository assessment requires a provisioned scanner image pinned by SHA-256.')
    credential = _token()
    suffix = uuid.uuid4().hex
    volume, clone, scanner, keeper = (f'{RESOURCE_PREFIX}{suffix}-{kind}' for kind in ('source', 'clone', 'scan', 'keeper'))
    def notify(stage, status, message):
        if progress:
            progress({'stage': stage, 'name': stage, 'status': status, 'message': message})
    def run_worker(name, flag, request, readonly, timeout):
        command = ['docker', 'run', '--rm', '--no-healthcheck', '--pull', 'never', '--name', name,
                   '--label', RESOURCE_LABEL, '--label', RESOURCE_OWNER_LABEL, '--read-only', '--cap-drop=ALL',
                   '--security-opt', 'no-new-privileges:true', '--user', '10001:10001',
                   '--memory', '1536m', '--memory-swap', '1536m', '--cpus', '2', '--pids-limit', '128',
                   '--network', 'bridge', '--ulimit', 'nofile=1024:1024',
                   '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=512m,mode=1777',
                   '--mount', f'type=volume,src={volume},dst=/source' + (',readonly' if readonly else ''),
                   '--workdir', '/tmp', '--env', 'HOME=/tmp', '--env', 'TMPDIR=/tmp',
                   '--env', 'PYTHONPATH=/app',
                   '--env', 'PYTHONDONTWRITEBYTECODE=1', '--entrypoint', 'python', '-i', image,
                   '-m', 'app.services.github_assessment', flag]
        code, output = _command(command, timeout=timeout, input_data=json.dumps(request).encode())
        if code == 124:
            raise AssessmentError('The isolated assessment reached its hard time limit. Review the repository size and supported coverage before retrying.')
        if code in (137, 143):
            raise AssessmentError('The isolated assessment was stopped or reached its resource limit. No completed scan can be inferred.')
        try:
            result = json.loads(output)
        except (ValueError, UnicodeError):
            raise AssessmentError('The isolated scanner could not return a valid report. Check scanner provisioning.') from None
        if code != 0 or not isinstance(result, dict):
            raise AssessmentError(_text(result.get('error') if isinstance(result, dict) else '', 300)
                                  or 'The isolated scanner did not complete.')
        return result
    try:
        notify('clone', 'running', 'Fetching a bounded repository snapshot from GitHub.')
        code, _ = _command(['docker', 'volume', 'create', '--label', RESOURCE_LABEL, '--label', RESOURCE_OWNER_LABEL,
                            '--driver', 'local', '--opt', 'type=tmpfs', '--opt', 'device=tmpfs',
                            '--opt', 'o=size=256m,uid=10001,gid=10001,mode=0700,nosuid,nodev,noexec', volume], timeout=30)
        if code != 0:
            raise AssessmentError('Docker could not create bounded temporary source storage.')
        # A tmpfs local volume is unmounted (and emptied) when its last user
        # exits. Keep one inert, isolated read-only mount alive between workers.
        code, _ = _command(['docker', 'run', '--detach', '--rm', '--no-healthcheck', '--pull', 'never', '--name', keeper,
                             '--label', RESOURCE_LABEL, '--label', RESOURCE_OWNER_LABEL, '--read-only', '--cap-drop=ALL',
                             '--security-opt', 'no-new-privileges:true', '--user', '10001:10001',
                             '--memory', '64m', '--memory-swap', '64m', '--cpus', '0.1', '--pids-limit', '8',
                             '--network', 'none', '--mount', f'type=volume,src={volume},dst=/source,readonly',
                             '--entrypoint', 'python', image, '-c', 'import time; time.sleep(1200)'], timeout=30)
        if code != 0:
            raise AssessmentError('Docker could not retain isolated temporary source storage.')
        snapshot = run_worker(clone, '--clone-worker', {**target, 'token': credential}, False, 160)
        credential = None
        notify('clone', 'completed', 'Exact commit captured; analysis receives a read-only snapshot and no GitHub credential.')
        notify('analysis', 'running', 'Running secret, dependency, inventory, configuration and targeted source checks.')
        result = run_worker(scanner, '--scan-worker', {**target, 'snapshot': snapshot}, True, 660)
        if (result.get('repository_url') != target['repository_url'] or result.get('ref') != ref
                or not re.fullmatch(r'[0-9a-f]{40,64}', str(result.get('commit', '')))
                or result.get('commit') != snapshot.get('commit')
                or result.get('status') not in {'completed', 'partial', 'failed'}
                or not isinstance(result.get('findings'), list) or len(result['findings']) > MAX_FINDINGS):
            raise AssessmentError('The scanner report does not match the requested snapshot.')
        for stage in result.get('stages', []):
            notify(stage['name'], stage['status'], stage['summary'])
        result['scanner_image'] = image
        result['assessment_policy'] = {'blocking_severities': ['HIGH', 'CRITICAL'],
                                       'unknown_dependency_severity': 'blocked',
                                       'unsupported_or_failed_checks': 'incomplete'}
        return result
    finally:
        credential = None
        # Exact generated names only; no user-selected Docker objects are touched.
        for name in (clone, scanner, keeper):
            try:
                _command(['docker', 'rm', '--force', name], timeout=15, limit=16384)
            except AssessmentError:
                pass
        try:
            _command(['docker', 'volume', 'rm', '--force', volume], timeout=15, limit=16384)
        except AssessmentError:
            pass


def _clean_environment():
    return {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp', 'TMPDIR': '/tmp',
            'LANG': 'C.UTF-8', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
            'GIT_TERMINAL_PROMPT': '0', 'GIT_LFS_SKIP_SMUDGE': '1',
            'GIT_ALLOW_PROTOCOL': 'https', 'GIT_ATTR_NOSYSTEM': '1', 'GIT_OPTIONAL_LOCKS': '0',
            'SYFT_PYTHON_SEARCH_REMOTE_LICENSES': 'false', 'SYFT_JAVA_USE_NETWORK': 'false'}


def _clone_worker(request):
    target = validate_github_target(request.get('repository_url'), request.get('ref'))
    token = request.get('token')
    if token is not None and (not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_]{20,255}', token)):
        raise AssessmentError('Invalid operator GitHub credential.')
    env = _clean_environment()
    credential_path, helper = Path('/tmp/github-token'), Path('/tmp/github-credential.py')
    git = ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'init.templateDir=',
           '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always',
           '-c', 'http.followRedirects=false', '-c', 'credential.helper=',
           '-c', 'filter.lfs.required=false', '-c', 'filter.lfs.smudge=', '-c', 'filter.lfs.process=']
    if token:
        credential_path.write_text(token, encoding='ascii'); credential_path.chmod(0o600)
        helper.write_text("import sys\nfrom pathlib import Path\n"
                          "values=dict(x.split('=',1) for x in sys.stdin.read().splitlines() if '=' in x)\n"
                          "if sys.argv[-1]=='get' and values.get('protocol')=='https' and values.get('host')=='github.com':\n"
                          " print('username=x-access-token\\npassword='+Path('/tmp/github-token').read_text())\n", encoding='ascii')
        git += ['-c', 'credential.helper=!python /tmp/github-credential.py']
    try:
        command = git + ['clone', '--no-recurse-submodules', '--depth=1', '--single-branch', '--no-tags', '--no-checkout',
                         target['repository_url'], str(SOURCE)]
        code, _ = _command(command, timeout=100, limit=1024 * 1024, env=env)
        if code != 0:
            raise AssessmentError('GitHub repository could not be fetched. Check URL, access, repository size and network availability.')
        ref = target['ref']
        revision = 'HEAD'
        if ref:
            code, _ = _command(git + ['-C', str(SOURCE), 'fetch', '--depth=1', '--no-tags', 'origin', ref],
                               timeout=40, limit=1024 * 1024, env=env)
            if code != 0:
                raise AssessmentError('The requested GitHub branch, tag or commit could not be fetched.')
            revision = 'FETCH_HEAD'
        code, commit = _command(git + ['-C', str(SOURCE), 'rev-parse', '--verify', revision + '^{commit}'], timeout=10, env=env)
        commit = commit.decode('ascii', errors='replace').strip()
        if code != 0 or not re.fullmatch(r'[0-9a-f]{40,64}', commit):
            raise AssessmentError('The fetched Git commit could not be verified.')
        code, _ = _command(git + ['-C', str(SOURCE), 'checkout', '--detach', '--force', commit], timeout=30, env=env)
        if code != 0:
            raise AssessmentError('Repository checkout exceeded its bounds or could not be read safely.')
        code, entries = _command(git + ['-C', str(SOURCE), 'ls-files', '--stage', '-z'], timeout=10,
                                limit=2 * 1024 * 1024, env=env)
        if code != 0:
            raise AssessmentError('Repository file inventory could not be captured.')
        submodules = sum(entry.startswith(b'160000 ') for entry in entries.split(b'\x00'))
        shutil.rmtree(SOURCE / '.git')
        files, size, symlinks, lfs = [], 0, 0, 0
        tree_digest = hashlib.sha256()
        for directory, directories, filenames in os.walk(SOURCE, followlinks=False):
            directories.sort()
            for item in list(directories):
                path = Path(directory) / item
                if path.is_symlink():
                    path.unlink(); directories.remove(item); symlinks += 1
            for filename in sorted(filenames):
                path = Path(directory) / filename
                mode = path.lstat().st_mode
                if stat.S_ISLNK(mode):
                    path.unlink(); symlinks += 1; continue
                if not stat.S_ISREG(mode):
                    raise AssessmentError('Repository contains an unsupported special file.')
                length = path.stat().st_size
                size += length
                if length > MAX_FILE_BYTES or size > MAX_SOURCE_BYTES or len(files) >= MAX_FILES:
                    raise AssessmentError('Repository exceeds assessment limits (128 MiB, 15,000 files, 16 MiB per file).')
                with path.open('rb') as source:
                    first = source.read(65536)
                    if first.startswith(b'version https://git-lfs.github.com/spec/v1\n'):
                        lfs += 1
                    content_digest = hashlib.sha256(first)
                    while chunk := source.read(65536):
                        content_digest.update(chunk)
                relative = path.relative_to(SOURCE).as_posix()
                tree_digest.update(os.fsencode(relative) + b'\x00' + str(length).encode() + b'\x00' + content_digest.digest())
                files.append(relative)
        return {'commit': commit, 'files_count': len(files), 'source_bytes': size,
                'source_tree_sha256': tree_digest.hexdigest(),
                'skipped_symlinks': symlinks, 'unfetched_submodules': submodules, 'unfetched_lfs_objects': lfs}
    finally:
        request.pop('token', None)
        token = None
        credential_path.unlink(missing_ok=True); helper.unlink(missing_ok=True)


def _finding(category, title, severity, *, file_path='', line=None, description='', remediation='', rule_id='', references=(), **extra):
    identity = json.dumps([category, rule_id, file_path, line, title, extra.get('package'), extra.get('installed_version')], sort_keys=True)
    return {'id': 'finding-' + hashlib.sha256(identity.encode()).hexdigest()[:20],
            'category': category, 'title': _text(title, 240), 'severity': severity if severity in SEVERITIES else 'UNKNOWN',
            'description': _text(description, 1200), 'file_path': _relative(file_path),
            'line': line if isinstance(line, int) and 0 < line <= 10000000 else None,
            'remediation': _text(remediation, 1200), 'rule_id': _text(rule_id, 150),
            'references': [url for ref in list(references)[:8] if (url := _reference(ref))], **extra}


def _secret_findings(report):
    if report is None:
        report = []
    if not isinstance(report, list) or any(not isinstance(item, dict) for item in report):
        raise AssessmentError('Gitleaks returned an invalid report structure.')
    return [_finding('secrets', 'Potential exposed credential', 'HIGH', file_path=item.get('File'),
                     line=item.get('StartLine'), rule_id=item.get('RuleID'),
                     description='Gitleaks matched a credential rule. Secret values and source snippets are intentionally omitted.',
                     remediation='Revoke or rotate the credential, remove it from tracked files and relevant history, and use a secret manager.',
                     references=['https://docs.github.com/en/code-security/secret-scanning/working-with-secret-scanning-and-push-protection/remediating-a-leaked-secret'])
            for item in report]


def _severity(vulnerabilities, group=None):
    candidates = [group.get('max_severity')] if isinstance(group, dict) else []
    for vuln in vulnerabilities:
        candidates.append((vuln.get('database_specific') or {}).get('severity'))
        candidates.extend(item.get('score') for item in vuln.get('severity', []) if isinstance(item, dict))
    levels = []
    for value in candidates:
        if isinstance(value, str) and value.upper() in SEVERITIES + ('MODERATE',):
            levels.append('MEDIUM' if value.upper() == 'MODERATE' else value.upper())
        else:
            try:
                number = float(value)
                if 0 <= number <= 10:
                    levels.append('CRITICAL' if number >= 9 else 'HIGH' if number >= 7 else 'MEDIUM' if number >= 4 else 'LOW')
            except (TypeError, ValueError):
                pass
    return min(levels, key=SEVERITIES.index) if levels else 'UNKNOWN'


def _dependency_findings(report):
    if not isinstance(report, dict) or not isinstance(report.get('results'), list):
        raise AssessmentError('OSV-Scanner returned an invalid report structure.')
    findings, packages = [], 0
    for result in report['results']:
        if not isinstance(result, dict) or not isinstance(result.get('packages'), list):
            raise AssessmentError('OSV-Scanner returned invalid package results.')
        path = (result.get('source') or {}).get('path', '')
        for entry in result['packages']:
            package = entry.get('package', {})
            if not isinstance(package, dict):
                raise AssessmentError('OSV-Scanner returned invalid package metadata.')
            packages += 1
            vulnerabilities = entry.get('vulnerabilities') or []
            groups = entry.get('groups') or []
            if vulnerabilities and not groups:
                groups = [{'ids': [v.get('id')] if v.get('id') else []} for v in vulnerabilities]
            for group in groups:
                ids = sorted({_text(value, 100) for value in group.get('ids', []) if isinstance(value, str) and value})
                if not ids:
                    continue
                related = [v for v in vulnerabilities if v.get('id') in ids or set(v.get('aliases', [])) & set(ids)]
                if not related:
                    related = vulnerabilities
                fixed = sorted({_text(event['fixed'], 120) for v in related for affected in v.get('affected', [])
                                for item in affected.get('ranges', []) for event in item.get('events', []) if event.get('fixed')})[:12]
                name, version = _text(package.get('name'), 150), _text(package.get('version'), 100)
                descriptions = [v.get('summary') or v.get('details') for v in related]
                findings.append(_finding('dependencies', f'{name}: {ids[0]}', _severity(related, group), file_path=path,
                                         rule_id=ids[0], description=next((value for value in descriptions if value), 'Known dependency vulnerability reported by OSV.'),
                                         remediation=('Upgrade to a compatible patched version; fixed versions reported by the advisory: ' + ', '.join(fixed) + '.'
                                                      if fixed else 'Review the advisory and upgrade, replace or remove the affected dependency. A fixed version was not reported.'),
                                         references=['https://osv.dev/vulnerability/' + item for item in ids[:4]],
                                         package=name, installed_version=version, ecosystem=_text(package.get('ecosystem'), 80),
                                         advisory_ids=ids[:12], fixed_versions=fixed))
    return findings, packages


def _configuration_findings(report):
    if not isinstance(report, dict) or not isinstance(report.get('Results', []), list):
        raise AssessmentError('Trivy returned an invalid configuration report.')
    findings, files = [], 0
    for result in report.get('Results') or []:
        files += 1
        for issue in result.get('Misconfigurations') or []:
            if issue.get('Status', 'FAIL') != 'FAIL':
                continue
            metadata = issue.get('CauseMetadata') or {}
            findings.append(_finding('configuration', issue.get('Title') or issue.get('ID'), str(issue.get('Severity', 'UNKNOWN')).upper(),
                                     file_path=result.get('Target'), line=metadata.get('StartLine'), rule_id=issue.get('ID'),
                                     description=issue.get('Description') or issue.get('Message'),
                                     remediation=issue.get('Resolution') or 'Review and fix the configuration according to the linked check.',
                                     references=[issue.get('PrimaryURL')] + (issue.get('References') or [])))
    return findings, files


def _inventory(report):
    if not isinstance(report, dict) or report.get('bomFormat') != 'CycloneDX' or not isinstance(report.get('components', []), list):
        raise AssessmentError('Syft returned an invalid CycloneDX inventory.')
    components, packages = [], []
    for raw in report.get('components') or []:
        if not isinstance(raw, dict):
            raise AssessmentError('Syft returned an invalid component.')
        package = {'name': _text(raw.get('name'), 180), 'version': _text(raw.get('version'), 120),
                   'type': _text(raw.get('type', 'library'), 40), 'purl': _text(raw.get('purl'), 500)}
        packages.append(package)
        component = {key: value for key, value in package.items() if value and key != 'type'}
        component['type'] = package['type'] if package['type'] in {'library', 'application', 'framework', 'file', 'container', 'operating-system', 'device', 'firmware'} else 'library'
        components.append(component)
        if len(packages) >= MAX_PACKAGES:
            break
    return {'packages': packages, 'package_count': len(report.get('components') or []), 'truncated': len(report.get('components') or []) > MAX_PACKAGES,
            'sbom': {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1, 'components': components},
            'scope': 'Static source/manifest inventory; not a built image or complete installed dependency environment.'}


def _call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _call_name(node.value) + '.' + node.attr
    return ''


def _source_findings(root):
    """Platform-owned targeted rules. Potential hotspots, never dataflow claims."""
    findings, scanned, skipped, languages, hotspots = [], 0, 0, Counter(), 0
    supported = {'.py': 'Python', '.js': 'JavaScript', '.jsx': 'JavaScript', '.ts': 'TypeScript', '.tsx': 'TypeScript', '.java': 'Java'}
    rules = {
        'SS-SAST-001': ('Potential dynamic code execution', 'Avoid eval/exec on external input. Replace dynamic execution with explicit operations and strict input validation.', 'CWE-95'),
        'SS-SAST-002': ('Review shell command construction', 'Prefer argument arrays without a shell. Validate input and avoid interpolating external values into operating-system commands.', 'CWE-78'),
        'SS-SAST-003': ('Review unsafe deserialization', 'Do not deserialize untrusted pickle or unsafe YAML input. Use a safe data format and a safe YAML loader.', 'CWE-502'),
        'SS-SAST-004': ('Review constructed SQL query', 'Use prepared statements or parameterized queries instead of concatenating SQL with input.', 'CWE-89'),
    }
    for directory, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = [name for name in directories if not (Path(directory) / name).is_symlink()]
        for filename in filenames:
            path = Path(directory) / filename
            language = supported.get(path.suffix.lower())
            if not language:
                continue
            if path.is_symlink() or path.stat().st_size > 512 * 1024 or scanned >= 4000:
                skipped += 1; continue
            try:
                text = path.read_text(encoding='utf-8')
            except (UnicodeError, OSError):
                skipped += 1; continue
            scanned += 1; languages[language] += 1
            locations = []
            if language == 'Python':
                try:
                    tree = ast.parse(text)
                except (SyntaxError, RecursionError):
                    skipped += 1; continue
                aliases = {}
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        aliases.update({item.asname or item.name: item.name for item in node.names})
                    if isinstance(node, ast.ImportFrom) and node.module:
                        aliases.update({item.asname or item.name: node.module + '.' + item.name for item in node.names})
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    name = _call_name(node.func)
                    parts = name.split('.', 1)
                    name = aliases.get(parts[0], parts[0]) + ('.' + parts[1] if len(parts) > 1 else '')
                    if name in {'eval', 'exec', 'builtins.eval', 'builtins.exec'}:
                        locations.append(('SS-SAST-001', node.lineno))
                    if name in {'os.system', 'os.popen'} or (name.startswith('subprocess.') and any(keyword.arg == 'shell' and isinstance(keyword.value, ast.Constant) and keyword.value.value is True for keyword in node.keywords)):
                        locations.append(('SS-SAST-002', node.lineno))
                    if name in {'pickle.load', 'pickle.loads', 'dill.load', 'dill.loads'} or (name == 'yaml.load' and not any(keyword.arg == 'Loader' and _call_name(keyword.value).endswith(('SafeLoader', 'BaseLoader')) for keyword in node.keywords)):
                        locations.append(('SS-SAST-003', node.lineno))
                    if name.endswith(('.execute', '.executemany')) and node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                        locations.append(('SS-SAST-004', node.lineno))
            else:
                # Deliberately narrow patterns; no semantic/dataflow assertion.
                patterns = [(r'\b(?:eval\s*\(|new\s+Function\s*\()', 'SS-SAST-001'),
                            (r'\b(?:child_process|childProcess)\s*\.\s*exec(?:Sync)?\s*\(', 'SS-SAST-002'),
                            (r'Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(', 'SS-SAST-002')]
                for number, line in enumerate(text.splitlines(), 1):
                    if line.lstrip().startswith(('//', '*', '/*')):
                        continue
                    for pattern, rule in patterns:
                        if re.search(pattern, line):
                            locations.append((rule, number))
                    # Avoid a repeated unbounded suffix scan at every call in
                    # an adversarial long line. Each statement is visited once.
                    for statement in line.split(';'):
                        last_construction = max(statement.rfind('+'), statement.rfind('`'))
                        if last_construction >= 0 and re.search(r'\b(?:executeQuery|executeUpdate|query)\s*\(', statement[:last_construction]):
                            locations.append(('SS-SAST-004', number))
            for rule, line in sorted(set(locations)):
                hotspots += 1
                if len(findings) >= MAX_FINDINGS * 2:
                    continue
                title, remediation, cwe = rules[rule]
                findings.append(_finding('source_code', title, 'MEDIUM', file_path=path.relative_to(root).as_posix(), line=line,
                                         rule_id=rule, description='A targeted static rule found a potentially dangerous API or construction. This is a review hotspot; exploitability and input flow were not proven.',
                                         remediation=remediation, references=['https://cwe.mitre.org/data/definitions/' + cwe.split('-')[1] + '.html'], confidence='review_required'))
    return findings, {'files_scanned': scanned, 'files_skipped': skipped, 'languages': dict(languages),
                      'hotspots_count': hotspots, 'findings_truncated': hotspots > len(findings),
                      'rules': list(rules), 'rule_version': '1', 'analysis': 'Targeted AST/pattern rules; no complete dataflow or framework analysis.'}


def _finalize(report):
    unique = {item['id']: item for item in report['findings']}
    findings = sorted(unique.values(), key=lambda item: (SEVERITIES.index(item['severity']), item['file_path'], item['id']))
    counts = dict.fromkeys(SEVERITIES, 0)
    for item in findings:
        counts[item['severity']] += 1
    report['summary'] = {'counts': counts, 'total': len(findings), 'returned': min(len(findings), MAX_FINDINGS),
                         'truncated': len(findings) > MAX_FINDINGS}
    report['findings'] = findings[:MAX_FINDINGS]
    incomplete = any(stage['status'] not in {'completed', 'findings'} for stage in report['stages'])
    incomplete |= report['summary']['truncated'] or report.get('inventory', {}).get('truncated', False)
    incomplete |= report.get('source_analysis', {}).get('findings_truncated', False)
    report['status'] = 'partial' if incomplete else 'completed'
    if counts['HIGH'] or counts['CRITICAL'] or any(item['category'] == 'dependencies' and item['severity'] == 'UNKNOWN' for item in findings):
        report['decision'] = 'blocked'
    elif incomplete:
        report['decision'] = 'incomplete'
    elif findings:
        report['decision'] = 'review'
    else:
        report['decision'] = 'no_findings'
    # Keep the result usable even for adversarially verbose input. Counts above
    # describe all collected findings; retained findings are ordered by severity.
    while len(json.dumps(report, ensure_ascii=True).encode()) > MAX_REPORT_BYTES - 2048:
        if report.get('inventory', {}).get('packages'):
            inventory = report['inventory']
            keep = len(inventory['packages']) // 2
            inventory['packages'] = inventory['packages'][:keep]
            inventory['sbom']['components'] = inventory['sbom']['components'][:keep]
            inventory['truncated'] = True
        elif report['findings']:
            report['findings'] = report['findings'][:len(report['findings']) // 2]
            report['summary']['returned'] = len(report['findings'])
            report['summary']['truncated'] = True
        else:
            raise AssessmentError('Assessment metadata exceeded its size limit.')
        report['status'] = 'partial'
        if report['decision'] != 'blocked':
            report['decision'] = 'incomplete'
    report['decision_explanation'] = {'blocked': 'High/critical findings or dependency vulnerabilities with unknown severity require remediation.',
                                      'incomplete': 'One or more checks lacked coverage or could not finish; no clean result can be inferred.',
                                      'review': 'Findings require review and remediation; exploitability may require manual assessment.',
                                      'no_findings': 'No findings in the completed checks at this snapshot. This does not establish that the repository is secure.'}[report['decision']]
    return report


def _scan_worker(request):
    target = validate_github_target(request.get('repository_url'), request.get('ref'))
    snapshot = request.get('snapshot', {})
    if not re.fullmatch(r'[0-9a-f]{40,64}', str(snapshot.get('commit', ''))) or not SOURCE.is_dir() or SOURCE.is_symlink():
        raise AssessmentError('The isolated source snapshot is invalid.')
    report = {'repository_url': target['repository_url'], 'ref': target['ref'], 'commit': snapshot['commit'],
              'scope': 'repository_snapshot', 'started_at': datetime.now(timezone.utc).isoformat(),
              'snapshot': snapshot, 'tools': dict(TOOLS), 'stages': [], 'coverage': [], 'findings': [], 'errors': [],
              'limitations': ['This static snapshot assessment is not a guarantee of security or release/runtime certification.',
                              'Git history, submodule contents, Git LFS objects, arbitrary builds and live runtime behaviour are not scanned.',
                              'Dependency results cover recognized pinned manifests/lockfiles; unresolved or unsupported dependencies can remain.',
                              'IaC checks cover Dockerfile, Kubernetes, CloudFormation, Azure ARM and Terraform plan JSON. Raw Terraform modules, Helm and Ansible are not evaluated; remote modules are never downloaded.',
                              'Targeted source rules do not provide complete language, framework, dataflow or exploitability analysis.']}
    trusted = Path('/tmp/trusted'); trusted.mkdir()
    for name, contents in [('gitleaks.toml', '[extend]\nuseDefault = true\n'), ('osv.toml', ''), ('syft.yaml', '{}\n'), ('trivy.yaml', '{}\n'), ('empty', '')]:
        (trusted / name).write_text(contents, encoding='utf-8')
    env = _clean_environment()
    # Configuration is trusted, but a stale or accidentally mis-provisioned
    # image must not silently claim checks with different tool versions.
    for executable, arguments in [('gitleaks', ['version']), ('osv-scanner', ['--version']),
                                  ('syft', ['version']), ('trivy', ['--version'])]:
        code, output = _command([executable, *arguments], timeout=10, limit=65536, env=env)
        version = TOOLS[executable]
        if code != 0 or not re.search(r'(?<![0-9.])' + re.escape(version) + r'(?![0-9.])', output.decode('utf-8', errors='replace')):
            raise AssessmentError('Scanner tool versions do not match the provisioned assessment profile.')
    def stage(name, operation):
        try:
            status, summary = operation()
        except Exception as exc:
            reason = str(exc) if isinstance(exc, AssessmentError) else 'The scanner returned unsupported or unreadable metadata.'
            status, summary = 'failed', f'{name} check could not complete. {reason}'
            report['errors'].append({'check': name, 'message': summary})
        report['stages'].append({'name': name, 'status': status, 'summary': summary})
        report['coverage'].append({'check': name, 'status': status, 'summary': summary})
    report['stages'].append({'name': 'clone', 'status': 'completed', 'summary': f"Fetched commit {snapshot['commit']} as a bounded read-only source snapshot."})
    if any(snapshot.get(key) for key in ('skipped_symlinks', 'unfetched_submodules', 'unfetched_lfs_objects')):
        report['stages'].append({'name': 'snapshot_coverage', 'status': 'partial', 'summary': 'Symlink targets, submodules or Git LFS objects were omitted; inspect snapshot counts.'})
    def secrets_check():
        path = Path('/tmp/secrets.json')
        code, _ = _command(['gitleaks', 'dir', '--config', str(trusted / 'gitleaks.toml'), '--gitleaks-ignore-path', str(trusted / 'empty'),
                            '--ignore-gitleaks-allow', '--redact', '--exit-code', '2', '--report-format', 'json', '--report-path', str(path),
                            '--no-banner', '--no-color', str(SOURCE)], timeout=120, env=env)
        if code not in (0, 2):
            raise AssessmentError('Secret scan failed.')
        findings = _secret_findings(_json_file(path))
        if bool(findings) != (code == 2):
            raise AssessmentError('Secret scanner exit status and findings disagree.')
        report['findings'].extend(findings)
        return ('findings' if findings else 'completed', f'{len(findings)} redacted credential finding(s); checked snapshot contents, not Git history.')
    def dependencies_check():
        path = Path('/tmp/dependencies.json')
        code, _ = _command(['osv-scanner', 'scan', 'source', '--recursive', '--no-ignore', '--no-call-analysis=all', '--no-resolve',
                            '--config', str(trusted / 'osv.toml'), '--all-packages', '--all-vulns', '--format', 'json', '--output-file', str(path),
                            str(SOURCE)], timeout=180, env=env)
        if code not in (0, 1, 128):
            raise AssessmentError('Dependency scan failed.')
        if code == 128:
            return 'not_supported', 'No supported dependency packages were extracted; add supported pinned lockfiles for vulnerability coverage.'
        # Full OSV advisories repeat long descriptions across dependency paths.
        # Bound that intermediate report separately, then retain only redacted,
        # deduplicated actionable fields under the much smaller public limit.
        findings, packages = _dependency_findings(_json_file(path, limit=64 * 1024 * 1024))
        if not packages:
            return 'not_supported', 'No recognized dependency versions were extracted; vulnerability coverage is unavailable.'
        if bool(findings) != (code == 1):
            raise AssessmentError('Dependency scanner exit status and findings disagree.')
        report['findings'].extend(findings)
        report['dependency_packages_scanned'] = packages
        return ('findings' if findings else 'completed', f'{packages} dependency package record(s) checked against OSV; {len(findings)} vulnerability group(s). No installation or call analysis.')
    def inventory_check():
        path = Path('/tmp/inventory.json')
        code, _ = _command(['syft', 'scan', 'dir:' + str(SOURCE), '--config', str(trusted / 'syft.yaml'),
                            '--output', 'cyclonedx-json=' + str(path), '--quiet'], timeout=90, env=env)
        if code != 0:
            raise AssessmentError('Inventory failed.')
        report['inventory'] = _inventory(_json_file(path))
        count = report['inventory']['package_count']
        return ('completed' if count else 'not_supported', f'{count} component(s) discovered in source/manifest inventory; not an installed environment or image SBOM.')
    def configuration_check():
        path = Path('/tmp/configuration.json')
        code, _ = _command(['trivy', 'config', '--config', str(trusted / 'trivy.yaml'), '--ignorefile', str(trusted / 'empty'),
                            '--format', 'json', '--output', str(path), '--include-non-failures', '--disable-telemetry', '--skip-version-check',
                            '--skip-check-update', '--misconfig-scanners', 'azure-arm,cloudformation,dockerfile,kubernetes,terraformplan-json',
                            '--timeout', '120s', '--cache-dir', '/tmp/trivy-cache',
                            str(SOURCE)], timeout=135, env=env)
        if code != 0:
            raise AssessmentError('Configuration scan failed.')
        findings, files = _configuration_findings(_json_file(path))
        report['findings'].extend(findings)
        unsupported = sum(path.name == 'Chart.yaml' or path.name == 'ansible.cfg' or path.suffix == '.tf' or path.name.endswith('.tf.json')
                          for path in SOURCE.rglob('*') if path.is_file() and not path.is_symlink())
        if unsupported:
            return 'partial', f'{files} supported configuration target(s), {len(findings)} finding(s); {unsupported} raw Terraform/Helm/Ansible marker(s) require separate review. Remote module fetching is disabled by excluding those parsers.'
        return ('findings' if findings else 'completed', f'{files} supported configuration target(s) evaluated; {len(findings)} misconfiguration finding(s).')
    def source_check():
        findings, details = _source_findings(SOURCE)
        report['source_analysis'] = details
        report['findings'].extend(findings)
        state = 'partial' if details['files_skipped'] or details['findings_truncated'] else ('findings' if findings else 'completed')
        if not details['files_scanned']:
            state = 'not_supported'
        return state, f"{details['files_scanned']} Python/JavaScript/TypeScript/Java file(s) checked with targeted platform rules; {details['hotspots_count']} review hotspot(s), {details['files_skipped']} skipped file(s)."
    for name, operation in [('secrets', secrets_check), ('dependencies', dependencies_check), ('inventory', inventory_check),
                            ('configuration', configuration_check), ('source_code', source_check)]:
        stage(name, operation)
    report['coverage'].extend([{'check': name, 'status': 'not_assessed', 'summary': summary} for name, summary in (
        ('history', 'Only the selected Git snapshot was scanned; historical credentials are not covered.'),
        ('build', 'Repository code, installers, tests, Dockerfiles and workflows were never executed.'),
        ('runtime', 'No deployment, dynamic penetration test or runtime integrity assessment was performed.'))])
    report['completed_at'] = datetime.now(timezone.utc).isoformat()
    return _finalize(report)


def _watchdog_expired(_signum, _frame):
    # Hard exit is intentional: broad per-check error handling must not swallow
    # the deadline, and Docker --rm must work even after the controller dies.
    os._exit(124)


def _install_worker_watchdog(seconds):
    if not hasattr(signal, 'SIGALRM') or not hasattr(signal, 'alarm'):
        raise AssessmentError('The isolated assessment worker requires a Linux process watchdog.')
    signal.signal(signal.SIGALRM, _watchdog_expired)
    signal.alarm(seconds)


def _main():
    try:
        operation = sys.argv[1:]
        if operation not in (['--clone-worker'], ['--scan-worker']):
            raise AssessmentError('Invalid isolated assessment operation.')
        _install_worker_watchdog(150 if operation == ['--clone-worker'] else 650)
        raw = sys.stdin.buffer.read(16385)
        if len(raw) > 16384:
            raise AssessmentError('Assessment request exceeds the size limit.')
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise AssessmentError('Invalid assessment request.')
        if operation == ['--clone-worker']:
            result = _clone_worker(request)
        elif operation == ['--scan-worker']:
            result = _scan_worker(request)
        output = json.dumps(result, ensure_ascii=True).encode()
        if len(output) > MAX_REPORT_BYTES:
            raise AssessmentError('Assessment report exceeded its size limit.')
        sys.stdout.buffer.write(output)
        return 0
    except Exception as exc:
        message = str(exc) if isinstance(exc, AssessmentError) else 'The isolated assessment could not complete safely.'
        sys.stdout.write(json.dumps({'error': _text(message, 300)}))
        return 1


if __name__ == '__main__':
    raise SystemExit(_main())
