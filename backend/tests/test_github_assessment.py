"""Security boundaries and report semantics of untrusted repository assessment."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import time
from unittest.mock import Mock

import pytest

from app.services import github_assessment as assessment


@pytest.mark.parametrize('url', [
    'http://github.com/owner/repo', 'https://evil.test/owner/repo',
    'https://github.com.evil.test/owner/repo', 'https://github.com@evil.test/owner/repo',
    'https://user:password@github.com/owner/repo', 'https://github.com:443/owner/repo',
    'https://github.com/owner/repo?token=secret', 'https://github.com/owner/repo#fragment',
    'https://github.com/owner/repo/tree/main', 'https://github.com/owner/%2e%2e',
    'https://github.com/owner/..', 'https://github.com/owner/.git',
    'https://github.com/owner/repo\n', 'https://github.com/owner/repo other',
    'git@github.com:owner/repo.git', 'file:///etc/passwd', '--upload-pack=malicious',
    None, 100,
])
def test_invalid_target_urls_are_user_errors(url):
    with pytest.raises(ValueError):
        assessment.validate_github_target(url)


@pytest.mark.parametrize('ref', ['--upload-pack=evil', '-main', 'main~1', 'main^{commit}', 'HEAD@{1}',
                                  'a..b', 'a//b', '../main', 'refs/remotes/origin/main', 'a.lock',
                                  'branch/.hidden', 'main\n', 'branch/', 'a' * 201, 42])
def test_invalid_refs_cannot_become_git_options_or_revision_expressions(ref):
    with pytest.raises(ValueError):
        assessment.validate_github_target('https://github.com/owner/repo', ref)


@pytest.mark.parametrize('ref', [None, 'main', 'feature/safe-scan', 'refs/heads/main', 'refs/tags/v1.0.0', 'a' * 40])
def test_supported_targets_are_canonicalized(ref):
    assert assessment.validate_github_target('https://github.com/Owner/repo.git/', ref) == {
        'repository_url': 'https://github.com/Owner/repo.git', 'owner': 'Owner', 'name': 'repo', 'ref': ref}


def test_gitleaks_report_never_copies_secret_snippet_or_match():
    secret = 'do-not-copy-this-secret'
    result = assessment._secret_findings([{'File': '/source/repository/.env', 'StartLine': 12,
                                          'RuleID': 'generic-api-key', 'Secret': secret, 'Match': secret,
                                          'Description': secret, 'Commit': secret, 'Author': secret}])
    assert secret not in json.dumps(result)
    assert result[0]['severity'] == 'HIGH'
    assert result[0]['file_path'] == '.env'
    assert result[0]['line'] == 12
    assert 'rotate' in result[0]['remediation']
    with pytest.raises(assessment.AssessmentError):
        assessment._secret_findings(['not an object'])


def test_osv_multiecosystem_report_captures_advisories_fixes_and_unknown_severity():
    report = {'results': [{'source': {'path': '/source/repository/package-lock.json'}, 'packages': [
        {'package': {'name': 'old-package', 'version': '1.0.0', 'ecosystem': 'npm'},
         'groups': [{'ids': ['GHSA-example', 'CVE-2026-1111'], 'max_severity': '9.8'}],
         'vulnerabilities': [{'id': 'GHSA-example', 'aliases': ['CVE-2026-1111'], 'summary': 'Known bad package',
                              'affected': [{'ranges': [{'events': [{'introduced': '0'}, {'fixed': '2.0.1'}]}]}]}]},
        {'package': {'name': 'python-package', 'version': '2', 'ecosystem': 'PyPI'},
         'vulnerabilities': [{'id': 'PYSEC-example', 'details': 'No numeric severity supplied'}]},
        {'package': {'name': 'clean', 'version': '3', 'ecosystem': 'Maven'}, 'vulnerabilities': []},
    ]}]}
    findings, count = assessment._dependency_findings(report)
    assert count == 3 and len(findings) == 2
    assert findings[0]['severity'] == 'CRITICAL'
    assert findings[0]['advisory_ids'] == ['CVE-2026-1111', 'GHSA-example']
    assert findings[0]['fixed_versions'] == ['2.0.1']
    assert findings[0]['file_path'] == 'package-lock.json'
    assert findings[1]['severity'] == 'UNKNOWN'
    assert findings[1]['ecosystem'] == 'PyPI'


def test_trivy_findings_do_not_include_code_snippet_or_nonfailures():
    report = {'Results': [{'Target': 'deployment.yaml', 'Misconfigurations': [
        {'ID': 'AVD-KSV-001', 'Title': 'Privileged container', 'Severity': 'HIGH', 'Status': 'FAIL',
         'Description': 'Container is privileged', 'Resolution': 'Remove privileged mode',
         'CauseMetadata': {'StartLine': 8, 'Code': {'Lines': [{'Content': 'secret-source-snippet'}]}},
         'PrimaryURL': 'https://avd.aquasec.com/misconfig/ksv001'},
        {'ID': 'pass', 'Title': 'Passed check', 'Severity': 'LOW', 'Status': 'PASS'},
    ]}]}
    findings, targets = assessment._configuration_findings(report)
    assert targets == 1 and len(findings) == 1
    assert findings[0]['line'] == 8 and findings[0]['severity'] == 'HIGH'
    assert 'secret-source-snippet' not in json.dumps(findings)


def test_inventory_strips_target_properties_paths_and_artifact_content(monkeypatch):
    monkeypatch.setattr(assessment, 'MAX_PACKAGES', 1)
    raw = {'bomFormat': 'CycloneDX', 'components': [
        {'name': 'thing', 'version': '1', 'type': 'library', 'purl': 'pkg:pypi/thing@1',
         'properties': [{'name': 'untrusted', 'value': 'secret-value'}], 'evidence': 'secret-value'},
        {'name': 'another', 'version': '2'},
    ]}
    result = assessment._inventory(raw)
    assert result['package_count'] == 2 and result['truncated'] is True
    assert result['sbom']['bomFormat'] == 'CycloneDX'
    assert len(result['packages']) == 1
    assert 'secret-value' not in json.dumps(result)


def test_targeted_source_rules_find_hotspots_without_copying_source(tmp_path):
    (tmp_path / 'app.py').write_text(
        'import subprocess as sp\nimport pickle\nfrom yaml import load, SafeLoader\n'
        'eval(user_input)\nsp.run(command, shell=True)\npickle.loads(data)\n'
        'load(data, Loader=SafeLoader)\nconnection.execute(f"SELECT {user_input}")\n', encoding='utf-8')
    (tmp_path / 'main.js').write_text('child_process.exec(command);\neval(input);\n// eval(ignored);\n', encoding='utf-8')
    (tmp_path / 'Main.java').write_text('Runtime.getRuntime().exec(command);\n', encoding='utf-8')
    findings, coverage = assessment._source_findings(tmp_path)
    assert coverage['files_scanned'] == 3 and coverage['files_skipped'] == 0
    assert len(findings) == 7
    assert {item['rule_id'] for item in findings} == {'SS-SAST-001', 'SS-SAST-002', 'SS-SAST-003', 'SS-SAST-004'}
    assert all(item['confidence'] == 'review_required' for item in findings)
    assert 'SELECT' not in json.dumps(findings)
    assert not any(item['line'] == 7 and item['file_path'] == 'app.py' for item in findings)


def test_oversized_or_unparseable_source_is_explicit_coverage_gap(tmp_path):
    (tmp_path / 'large.py').write_bytes(b'x' * (512 * 1024 + 1))
    (tmp_path / 'broken.py').write_text('def not valid syntax')
    findings, coverage = assessment._source_findings(tmp_path)
    assert not findings and coverage['files_skipped'] == 2


@pytest.mark.parametrize('severity,category,stage_status,expected', [
    ('HIGH', 'secrets', 'completed', 'blocked'), ('CRITICAL', 'dependencies', 'completed', 'blocked'),
    ('UNKNOWN', 'dependencies', 'completed', 'blocked'), ('MEDIUM', 'source_code', 'completed', 'review'),
    (None, None, 'completed', 'no_findings'), (None, None, 'not_supported', 'incomplete'),
    ('HIGH', 'secrets', 'failed', 'blocked'),
])
def test_decision_never_calls_missing_coverage_or_unknown_vulnerability_clean(severity, category, stage_status, expected):
    report = {'stages': [{'name': 'dependencies', 'status': stage_status}], 'findings': []}
    if severity:
        report['findings'].append(assessment._finding(category, 'Issue', severity))
    result = assessment._finalize(report)
    assert result['decision'] == expected
    assert result['status'] == ('completed' if stage_status == 'completed' else 'partial')


def test_report_truncation_retains_full_counts_and_blocking_finding(monkeypatch):
    monkeypatch.setattr(assessment, 'MAX_FINDINGS', 1)
    report = {'stages': [{'name': 'secrets', 'status': 'completed'}], 'findings': [
        assessment._finding('source_code', 'Low', 'LOW'), assessment._finding('secrets', 'High', 'HIGH')]}
    result = assessment._finalize(report)
    assert result['summary']['total'] == 2 and result['summary']['returned'] == 1
    assert result['summary']['counts']['HIGH'] == 1 and result['summary']['counts']['LOW'] == 1
    assert result['summary']['truncated'] is True and result['status'] == 'partial'
    assert result['findings'][0]['severity'] == 'HIGH' and result['decision'] == 'blocked'


def test_sanitizers_reject_escaping_paths_and_active_links_and_redact_known_tokens():
    assert assessment._relative('/etc/passwd') == '[unavailable]'
    assert assessment._relative('../../private') == '[unavailable]'
    assert assessment._reference('javascript:alert(1)') is None
    assert assessment._reference('https://user:password@example.com') is None
    assert '[REDACTED]' in assessment._text('ghp_' + 'a' * 40)
    assert '\x1b' not in assessment._text('\x1b[31mred\x00')


def test_required_scanner_image_is_immutable_before_any_docker_command(monkeypatch):
    monkeypatch.setenv('SECURESPHERE_ASSESSMENT_IMAGE', 'scanner:latest')
    monkeypatch.setattr(assessment, '_command', lambda *a, **k: pytest.fail('Docker should not run'))
    with pytest.raises(assessment.AssessmentError, match='SHA-256'):
        assessment.assess_github_repository('https://github.com/owner/repo')


def test_operator_token_requires_absolute_file_and_strict_contents(tmp_path, monkeypatch):
    monkeypatch.setenv('SECURESPHERE_GITHUB_TOKEN_FILE', 'relative')
    with pytest.raises(assessment.AssessmentError):
        assessment._token()
    token = tmp_path / 'token'; token.write_text('token-with\nmalicious-header')
    monkeypatch.setenv('SECURESPHERE_GITHUB_TOKEN_FILE', str(token))
    with pytest.raises(assessment.AssessmentError):
        assessment._token()
    token.write_text('github_pat_' + 'x' * 40)
    assert assessment._token() == 'github_pat_' + 'x' * 40


@pytest.fixture
def docker_mock(monkeypatch):
    calls = []
    target = assessment.validate_github_target('https://github.com/owner/repo', 'main')
    snapshot = {'commit': 'a' * 40, 'files_count': 1, 'source_bytes': 1}
    result = {**target, 'commit': snapshot['commit'], 'status': 'completed', 'stages': [], 'findings': []}
    def command(args, **kwargs):
        calls.append((args, kwargs))
        if '--clone-worker' in args:
            return 0, json.dumps(snapshot).encode()
        if '--scan-worker' in args:
            return 0, json.dumps(result).encode()
        return 0, b''
    monkeypatch.setenv('SECURESPHERE_ASSESSMENT_IMAGE', 'sha256:' + 'b' * 64)
    monkeypatch.setattr(assessment, '_command', command)
    monkeypatch.setattr(assessment, '_token', lambda: 'github_pat_' + 's' * 40)
    return calls, result


def test_docker_sandbox_shares_only_bounded_readonly_source_and_sends_credential_to_clone_stdin(docker_mock):
    calls, result = docker_mock
    events = []
    report = assessment.assess_github_repository('https://github.com/owner/repo', 'main', progress=events.append)
    assert all(report[key] == value for key, value in result.items())
    assert report['scanner_image'] == 'sha256:' + 'b' * 64
    assert report['assessment_policy']['blocking_severities'] == ['HIGH', 'CRITICAL']
    clone = next(item for item in calls if '--clone-worker' in item[0])
    scan = next(item for item in calls if '--scan-worker' in item[0])
    for args, kwargs in (clone, scan):
        assert '--read-only' in args and '--cap-drop=ALL' in args
        assert args[args.index('--user') + 1] == '10001:10001'
        assert '--security-opt' in args and '--pids-limit' in args and '--memory' in args
        assert not any('/var/run/docker.sock' in arg or 'type=bind' in arg for arg in args)
        assert not any('github_pat_' in arg for arg in args)
    assert ',readonly' not in clone[0][clone[0].index('--mount') + 1]
    assert scan[0][scan[0].index('--mount') + 1].endswith(',readonly')
    assert json.loads(clone[1]['input_data'])['token'].startswith('github_pat_')
    assert 'token' not in json.loads(scan[1]['input_data'])
    assert any('size=256m' in arg for arg in calls[0][0])
    assert len([args for args, _ in calls if args[:3] == ['docker', 'rm', '--force']]) == 3
    keeper = next(args for args, _ in calls if '--detach' in args)
    assert keeper[keeper.index('--network') + 1] == 'none'
    assert keeper[keeper.index('--mount') + 1].endswith(',readonly')
    for args in (calls[0][0], clone[0], scan[0], keeper):
        assert assessment.RESOURCE_LABEL in args and assessment.RESOURCE_OWNER_LABEL in args
    for args in (clone[0], scan[0], keeper):
        assert args[args.index('--name') + 1].startswith('securesphere-integration-assessment-')
    assert calls[0][0][-1].startswith('securesphere-integration-assessment-')
    assert calls[-1][0][:4] == ['docker', 'volume', 'rm', '--force']
    assert events[0]['stage'] == 'clone' and events[-1]['stage'] == 'analysis'


def test_mismatched_snapshot_is_rejected_and_resources_are_cleaned(docker_mock):
    calls, result = docker_mock
    result['commit'] = 'c' * 40
    with pytest.raises(assessment.AssessmentError, match='match'):
        assessment.assess_github_repository('https://github.com/owner/repo', 'main')
    assert calls[-1][0][:4] == ['docker', 'volume', 'rm', '--force']


def test_clone_failure_always_removes_generated_containers_and_volume(docker_mock, monkeypatch):
    calls, _ = docker_mock
    previous = assessment._command
    def fail(args, **kwargs):
        if '--clone-worker' in args:
            calls.append((args, kwargs))
            raise assessment.AssessmentError('Assessment exceeded its time limit.')
        return previous(args, **kwargs)
    monkeypatch.setattr(assessment, '_command', fail)
    with pytest.raises(assessment.AssessmentError, match='time limit'):
        assessment.assess_github_repository('https://github.com/owner/repo', 'main')
    assert not any('--scan-worker' in args for args, _ in calls)
    assert calls[-1][0][:4] == ['docker', 'volume', 'rm', '--force']


def test_command_times_out_and_bounds_untrusted_output():
    with pytest.raises(assessment.AssessmentError, match='time limit'):
        assessment._command([sys.executable, '-c', 'import time;time.sleep(3)'], timeout=0.05)
    with pytest.raises(assessment.AssessmentError, match='size limit'):
        assessment._command([sys.executable, '-c', 'import sys;sys.stdout.write("x"*100000)'], limit=1024)


def test_json_report_bound_and_malformed_report_are_enforced(tmp_path, monkeypatch):
    path = tmp_path / 'report.json'
    path.write_text('not-json')
    with pytest.raises(assessment.AssessmentError, match='unreadable'):
        assessment._json_file(path)
    monkeypatch.setattr(assessment, 'MAX_REPORT_BYTES', 8)
    path.write_text('{"too-large":true}')
    with pytest.raises(assessment.AssessmentError, match='size limit'):
        assessment._json_file(path)
    assert assessment._json_file(path, limit=32) == {'too-large': True}


def test_verbose_reports_are_trimmed_without_losing_block_decision(monkeypatch):
    monkeypatch.setattr(assessment, 'MAX_REPORT_BYTES', 7000)
    findings = [assessment._finding('dependencies', f'Package {i}', 'HIGH', description='a' * 1200,
                                    remediation='b' * 1200, file_path=f'{i}.txt') for i in range(10)]
    report = assessment._finalize({'stages': [{'name': 'dependencies', 'status': 'findings'}], 'findings': findings})
    assert len(json.dumps(report).encode()) < 7000
    assert report['status'] == 'partial' and report['decision'] == 'blocked'
    assert report['summary']['counts']['HIGH'] == 10
    assert report['summary']['returned'] < 10 and report['summary']['truncated'] is True


def test_many_unclosed_sql_calls_do_not_create_quadratic_source_scan(tmp_path):
    (tmp_path / 'adversarial.js').write_text('query(' * 70000)
    start = time.monotonic()
    findings, details = assessment._source_findings(tmp_path)
    assert time.monotonic() - start < 5
    assert not findings and details['files_scanned'] == 1


def test_child_deadline_uses_uncatchable_exit_and_posix_alarm(monkeypatch):
    alarm, register = Mock(), Mock()
    monkeypatch.setattr(assessment.signal, 'SIGALRM', 14, raising=False)
    monkeypatch.setattr(assessment.signal, 'alarm', alarm, raising=False)
    monkeypatch.setattr(assessment.signal, 'signal', register)
    assessment._install_worker_watchdog(650)
    alarm.assert_called_once_with(650)
    register.assert_called_once_with(14, assessment._watchdog_expired)
    exit_process = Mock(side_effect=SystemExit(124))
    monkeypatch.setattr(assessment.os, '_exit', exit_process)
    with pytest.raises(SystemExit) as stopped:
        assessment._watchdog_expired(14, None)
    assert stopped.value.code == 124
    exit_process.assert_called_once_with(124)


@pytest.mark.parametrize('seconds,labels,name_valid,timestamp_valid,expected', [
    (1600, True, True, True, True), (100, True, True, True, False),
    (1600, False, True, True, False), (1600, True, False, True, False),
    (1600, True, True, False, False), (-100, True, True, True, False),
])
def test_stale_container_janitor_requires_age_label_name_id_and_valid_metadata(monkeypatch, seconds, labels, name_valid, timestamp_valid, expected):
    now = datetime.now(timezone.utc)
    name = assessment.RESOURCE_PREFIX + 'a' * 32 + '-scan' if name_valid else 'unrelated-user-container'
    metadata = {'Name': '/' + name, 'Id': 'b' * 64, 'Config': {'Labels': {
        'securesphere.assessment': 'true' if labels else 'false', 'securesphere.integration': assessment.RESOURCE_OWNER}},
                'Created': (now - timedelta(seconds=seconds)).isoformat() if timestamp_valid else 'untrusted-timestamp'}
    calls = []
    def command(args, **kwargs):
        calls.append(args)
        if args[:3] == ['docker', 'ps', '--all']:
            return 0, ('b' * 12 + '\n').encode()
        if args[:3] == ['docker', 'container', 'inspect']:
            return 0, json.dumps([metadata]).encode()
        return 0, b''
    monkeypatch.setattr(assessment, '_command', command)
    result = assessment.cleanup_stale_assessment_resources(now=now)
    listing = next(args for args in calls if args[:3] == ['docker', 'ps', '--all'])
    assert 'label=' + assessment.RESOURCE_LABEL in listing
    assert 'label=' + assessment.RESOURCE_OWNER_LABEL in listing
    assert result['containers_removed'] == int(expected)
    removals = [args for args in calls if args[:3] == ['docker', 'rm', '--force']]
    assert bool(removals) is expected
    if expected:
        assert removals == [['docker', 'rm', '--force', 'b' * 64]]


@pytest.mark.parametrize('active,expected', [(False, 1), (True, 0)])
def test_stale_source_volumes_are_revalidated_and_never_force_removed(monkeypatch, active, expected):
    now = datetime.now(timezone.utc)
    name = assessment.RESOURCE_PREFIX + 'c' * 32 + '-source'
    metadata = {'Name': name, 'Labels': {'securesphere.assessment': 'true',
                                      'securesphere.integration': assessment.RESOURCE_OWNER},
                'CreatedAt': (now - timedelta(seconds=1600)).isoformat()}
    calls = []
    def command(args, **kwargs):
        calls.append(args)
        if args[:3] == ['docker', 'volume', 'ls']:
            return 0, (name + '\nunrelated-volume\n--all\n').encode()
        if args[:3] == ['docker', 'volume', 'inspect']:
            return 0, json.dumps([metadata]).encode()
        if args[:3] == ['docker', 'volume', 'rm']:
            return (1 if active else 0), b''
        return 0, b''
    monkeypatch.setattr(assessment, '_command', command)
    result = assessment.cleanup_stale_assessment_resources(now=now)
    listing = next(args for args in calls if args[:3] == ['docker', 'volume', 'ls'])
    assert 'label=' + assessment.RESOURCE_LABEL in listing
    assert 'label=' + assessment.RESOURCE_OWNER_LABEL in listing
    assert result['volumes_removed'] == expected
    assert ['docker', 'volume', 'rm', name] in calls
    assert not any('--force' in args for args in calls)
    assert not any('unrelated-volume' in args or '--all' == args[-1] for args in calls)


@pytest.mark.parametrize('prefix,owner', [
    ('securesphere-assessment-', None),
    ('securesphere-assessment-', 'securesphere-integration'),
    ('securesphere-integration-assessment-', None),
    ('securesphere-integration-assessment-', 'securesphere'),
    ('another-stack-assessment-', 'another-stack'),
])
def test_janitor_never_removes_legacy_or_foreign_stack_resources(monkeypatch, prefix, owner):
    """Even a broad/misbehaving daemon listing cannot bypass owner revalidation."""
    now = datetime.now(timezone.utc)
    labels = {'securesphere.assessment': 'true'}
    if owner is not None:
        labels['securesphere.integration'] = owner
    container_name = prefix + 'a' * 32 + '-scan'
    volume_name = prefix + 'a' * 32 + '-source'
    created = (now - timedelta(hours=2)).isoformat()
    calls = []
    def command(args, **kwargs):
        calls.append(args)
        if args[:3] == ['docker', 'ps', '--all']:
            return 0, ('b' * 12 + '\n').encode()
        if args[:3] == ['docker', 'container', 'inspect']:
            return 0, json.dumps([{'Name': '/' + container_name, 'Id': 'b' * 64,
                                  'Config': {'Labels': labels}, 'Created': created}]).encode()
        if args[:3] == ['docker', 'volume', 'ls']:
            return 0, (volume_name + '\n').encode()
        if args[:3] == ['docker', 'volume', 'inspect']:
            return 0, json.dumps([{'Name': volume_name, 'Labels': labels, 'CreatedAt': created}]).encode()
        if args[:2] == ['docker', 'rm'] or args[:3] == ['docker', 'volume', 'rm']:
            pytest.fail('Legacy or foreign resources must never be removed')
        return 0, b''
    monkeypatch.setattr(assessment, '_command', command)
    assert assessment.cleanup_stale_assessment_resources(now=now) == {
        'containers_removed': 0, 'volumes_removed': 0, 'errors': 0}


def test_janitor_daemon_or_metadata_errors_do_not_break_worker_startup(monkeypatch):
    monkeypatch.setattr(assessment, '_command', Mock(side_effect=assessment.AssessmentError('Tool unavailable.')))
    assert assessment.cleanup_stale_assessment_resources()['errors'] == 1


@pytest.mark.parametrize('code,phrase', [(124, 'hard time limit'), (137, 'resource limit'), (143, 'resource limit')])
def test_child_hard_deadline_or_termination_is_actionable_and_always_cleaned(docker_mock, monkeypatch, code, phrase):
    calls, _ = docker_mock
    previous = assessment._command
    def terminated(args, **kwargs):
        if '--scan-worker' in args:
            calls.append((args, kwargs))
            return code, b''
        return previous(args, **kwargs)
    monkeypatch.setattr(assessment, '_command', terminated)
    with pytest.raises(assessment.AssessmentError, match=phrase):
        assessment.assess_github_repository('https://github.com/owner/repo', 'main')
    assert calls[-1][0][:4] == ['docker', 'volume', 'rm', '--force']
