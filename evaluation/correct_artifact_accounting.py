"""Derive a transparent correction for native post-signing tamper detections.

Original trial records, native reports and timing values are never edited. The
former classifier recognized only a digest mismatch although an appended byte
is correctly rejected earlier by the existing artifact-size binding check.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_experiments import aggregate, write_json

REVISION = 'artifact-integrity-accounting-v1'
NATIVE_REJECTIONS = {'artifact_size_mismatch', 'artifact_digest_mismatch'}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def contained(root, relative):
    path = (root / relative).resolve()
    require(path.is_relative_to(root.resolve()), 'A raw-record path escapes the original cohort.')
    return path


def correction_for(record, raw_root, cohort, output):
    """Validate actual native proof before changing any derived classification."""
    original_path = contained(raw_root, record['raw_record'])
    require(original_path.is_relative_to(cohort), 'The original record belongs to another cohort.')
    require(json.loads(original_path.read_text(encoding='utf-8')) == record,
            'The cohort accumulator and original record differ.')
    require(record['scenario'] == record['kind'] == 'tampered_artifact' and record['method'] == 'securesphere',
            'Only the original tampered-artifact SecureSphere classification can be corrected.')
    require(record['outcome'] == 'operational_error' and record['detected'] is None,
            'This record is not the known unrecognized native integrity rejection.')
    native_root = original_path.parent
    observations_path = native_root / 'real-stage-observations.json'
    pipeline_path = native_root / 'pipeline-result.json'
    observations = json.loads(observations_path.read_text(encoding='utf-8'))
    pipeline = json.loads(pipeline_path.read_text(encoding='utf-8'))
    require(pipeline['pipeline_run_id'] == record['run_id'] and pipeline['status'] == 'failed'
            and pipeline['policy_decision'] == 'deny' and not pipeline.get('stage_errors'),
            'A native denied pipeline without operational stage errors is required.')
    candidates = [item for item in observations if item.get('stage') == 'signing' and item.get('controlled_mutation')]
    require(len(candidates) == 1, 'Exactly one actual controlled post-signing mutation is required.')
    observation = candidates[0]
    mutation, native = observation['controlled_mutation'], observation['result']
    require(mutation.get('before_sha256') and mutation.get('after_sha256')
            and mutation['before_sha256'] != mutation['after_sha256'],
            'The native observation does not prove changed artifact bytes.')
    reason = native.get('details', {}).get('rejection_reason')
    require(native.get('stage') == 'signing' and native.get('status') == 'fail'
            and reason in NATIVE_REJECTIONS and native['pipeline_run_id'] == record['run_id']
            and native.get('details', {}).get('execution_status') != 'blocked',
            'The native verifier did not return the required artifact-integrity rejection.')
    signing = [item for item in pipeline['evidence'] if item['stage'] == 'signing']
    build = [item for item in pipeline['evidence'] if item['stage'] == 'build']
    require(len(signing) == 1 and signing[0] == native, 'The returned and persisted signing evidence do not match.')
    require(len(build) == 1 and build[0]['status'] == 'pass'
            and any(item['sha256'] == mutation['before_sha256'] for item in build[0]['details']['artifacts']),
            'The pre-mutation hash does not match the successful native build.')
    gates = [item for item in pipeline['policy_evaluations'] if item['stage'] == 'signing']
    require(len(gates) == 1 and gates[0]['decision'] == 'deny'
            and 'failed_stage:signing' in gates[0]['reasons'], 'The actual signing gate did not deny the release.')
    corrected_path = output / record['scenario'] / str(record['replicate']) / record['method'] / 'record.json'
    corrected = {**record, 'outcome': 'security_detected', 'detected': True, 'caught_stage': 'signing',
        'reason_codes': sorted(set(record['reason_codes']) | {reason}),
        'raw_record': corrected_path.relative_to(raw_root).as_posix(),
        'original_record': record['raw_record'], 'original_record_sha256': sha256(original_path),
        'classification_revision': REVISION,
        'classification_correction': {
            'reason': 'Native size/digest binding rejection was not recognized by the former evaluator classifier.',
            'original_outcome': record['outcome'], 'original_detected': record['detected'],
            'original_caught_stage': record['caught_stage'], 'native_rejection_reason': reason}}
    changes = {'original_record': record['raw_record'], 'derived_record': corrected['raw_record'],
        'before': {key: record[key] for key in ('outcome', 'detected', 'caught_stage', 'reason_codes')},
        'after': {key: corrected[key] for key in ('outcome', 'detected', 'caught_stage', 'reason_codes')},
        'proof_files': [{'path': path.relative_to(raw_root).as_posix(), 'sha256': sha256(path)}
                        for path in (original_path, observations_path, pipeline_path)]}
    return corrected, changes


def correct(cohort, raw_root, *, publish_to=None):
    raw_root, cohort = raw_root.resolve(), cohort.resolve()
    require(cohort.is_relative_to(raw_root), 'The cohort must be beneath the declared raw-output root.')
    output = cohort / 'accounting-correction'
    require(not output.exists(), 'The derived correction directory already exists; original or derived records will not be overwritten.')
    source = cohort / 'records.json'
    records = json.loads(source.read_text(encoding='utf-8'))
    derived, changes = [], []
    # Validate every affected row before creating output, so an unproven record
    # cannot leave a partially published correction that appears complete.
    for record in records:
        if record['kind'] == 'tampered_artifact' and record['method'] == 'securesphere':
            corrected, change = correction_for(record, raw_root, cohort, output)
            derived.append(corrected);changes.append(change)
        else:
            derived.append(record)
    require(changes, 'No matching native artifact-rejection records were found.')
    output.mkdir()
    for record in derived:
        if record.get('classification_revision') == REVISION:
            write_json(raw_root / record['raw_record'], record)
    write_json(output / 'records.json', derived)
    aggregate(derived, output, smoke=False)
    annotation = (
        '**Derived accounting correction; no new measured trials.** The original cohort and all native/raw records remain unchanged. '
        f"Only {len(changes)} SecureSphere tampered-artifact classification row(s) were corrected: "
        'the real verifier had already rejected changed artifact size/digest and the normal signing gate denied release. '
        'The previous evaluator recognized only the digest spelling. Every timing, source commit, run ID and other trial value is unchanged. '
        'Size rejection occurs before another cryptographic CLI verification of the altered bytes; it is not a claim that Cosign verified a bad signature. '
        'See `correction-manifest.json` and each derived record\'s `original_record` pointer. A subsequent diagnostic cohort, if run, is separate and is not pooled here.\n\n')
    report = output / 'results.md'
    text = report.read_text(encoding='utf-8')
    title, rest = text.split('\n', 1)
    report.write_text(title + '\n\n' + annotation + rest.lstrip('\n'), encoding='utf-8')
    manifest = {'classification_revision': REVISION, 'derived_at': datetime.now(timezone.utc).isoformat(),
        'source_cohort': cohort.relative_to(raw_root).as_posix(), 'original_records_sha256': sha256(source),
        'original_trial_count': len(records), 'corrected_classification_count': len(changes),
        'original_records_modified': False, 'measurement_values_modified': False,
        'native_proofs': 'Actual changed artifact hashes, native signing rejection and denied signing policy gate.',
        'corrections': changes}
    write_json(output / 'correction-manifest.json', manifest)
    # Check the source accumulator again after all derived output is written.
    require(sha256(source) == manifest['original_records_sha256'], 'The original accumulator changed during derivation.')
    if publish_to:
        publish_to.mkdir(parents=True, exist_ok=True)
        for name in ('results.csv', 'stage_timings.csv', 'results.md', 'summary.json'):
            shutil.copyfile(output / name, publish_to / name)
    print(json.dumps({'source_cohort': manifest['source_cohort'], 'derived_directory': str(output),
                      'original_trial_count': len(records), 'corrected_classification_count': len(changes),
                      'original_records_modified': False, 'measurement_values_modified': False}, indent=2))
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cohort', type=Path, required=True)
    parser.add_argument('--raw-root', type=Path, default=Path(__file__).resolve().parents[1] / 'docs/evaluation/raw')
    parser.add_argument('--publish-to', type=Path)
    args = parser.parse_args(argv)
    try:
        correct(args.cohort, args.raw_root, publish_to=args.publish_to)
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'No accounting correction published: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
