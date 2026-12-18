"""Audit actual trial records and derive paired/scenario-specific statistics."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys

RESULT_FIELDS=('experiment_id','scenario','kind','replicate','method','outcome',
               'detected','caught_stage','gate_decision','reason_codes',
               'total_seconds','commit','run_id','raw_record')
STAGE_FIELDS=('experiment_id','scenario','replicate','method','stage','duration_seconds','raw_record')
CLASSIFICATION_FIELDS={'outcome','detected','caught_stage','reason_codes','raw_record'}
CORRECTION_FIELDS={'original_record','original_record_sha256','classification_revision','classification_correction'}
ARTIFACT_REJECTIONS={'artifact_size_mismatch','artifact_digest_mismatch'}


def rows(path):
    with path.open(encoding='utf-8',newline='') as source:return list(csv.DictReader(source))


def metric(values):
    return {'n':len(values),'mean':statistics.mean(values),'min':min(values),'max':max(values),
        'sample_stddev':statistics.stdev(values) if len(values)>1 else None} if values else None


def load(path):return json.loads(path.read_text(encoding='utf-8'))


def record_path(raw,relative):
    if not isinstance(relative,str) or not relative or Path(relative).is_absolute():
        raise ValueError('Raw record path must be relative to the recorded data root.')
    candidate=raw/relative
    path=candidate.resolve()
    if (not path.is_relative_to(raw.resolve()) or path.name!='record.json'
            or candidate.is_symlink() or candidate.is_junction()):
        raise ValueError('Raw record must stay inside the recorded experiment directory.')
    return path


def measured_seconds(value):
    if isinstance(value,bool):raise ValueError('Measured time cannot be a boolean.')
    try:seconds=float(value)
    except (ValueError,TypeError) as exc:raise ValueError('Invalid measured duration.') from exc
    if not math.isfinite(seconds) or seconds<0:raise ValueError('Invalid measured duration.')
    return seconds


def artifact_native_proof(record,folder):
    pipeline=load(folder/'pipeline-result.json')
    evidence={item['stage']:item for item in pipeline.get('evidence',[])}
    signing=evidence.get('signing',{})
    reason=signing.get('details',{}).get('rejection_reason')
    if (reason not in ARTIFACT_REJECTIONS or signing.get('status')!='fail'
            or evidence.get('build',{}).get('status')!='pass'
            or pipeline.get('policy_decision')!='deny'
            or not any(item.get('stage')=='signing' and item.get('decision')=='deny'
                       and 'failed_stage:signing' in item.get('reasons',[])
                       for item in pipeline.get('policy_evaluations',[]))):
        raise ValueError('The real artifact verifier and native signing gate did not reject the mutation.')
    observations=load(folder/'real-stage-observations.json')
    built={item.get('sha256') for item in evidence.get('build',{}).get('details',{}).get('artifacts',[])}
    for item in observations:
        mutation=item.get('controlled_mutation',{})
        before,after=mutation.get('before_sha256'),mutation.get('after_sha256')
        if (item.get('stage')=='signing' and item.get('result')==signing
                and isinstance(before,str) and isinstance(after,str)
                and len(before)==len(after)==64
                and all(c in '0123456789abcdef' for c in before+after)
                and before in built and before!=after):
            return reason
    raise ValueError('The saved raw observation does not establish a changed signed artifact.')


def native_record_folder(record,raw,folder):
    """Allow only an explicit, verifiable classification-only correction copy."""
    if 'original_record' not in record:
        if CORRECTION_FIELDS & record.keys():raise ValueError('Incomplete classification correction metadata.')
        return folder
    original_path=record_path(raw,record['original_record'])
    original=load(original_path)
    if ('original_record' in original or original.get('raw_record')!=record['original_record']
            or hashlib.sha256(original_path.read_bytes()).hexdigest()!=record.get('original_record_sha256')
            or record.get('classification_revision')!='artifact-integrity-accounting-v1'):
        raise ValueError('Classification correction does not identify its unchanged original record.')
    stable=lambda item:{key:value for key,value in item.items() if key not in CLASSIFICATION_FIELDS|CORRECTION_FIELDS}
    if stable(record)!=stable(original) or set(record)-set(original)!=CORRECTION_FIELDS:
        raise ValueError('Classification correction changed nonclassification data or added unknown fields.')
    if (record.get('kind')!='tampered_artifact' or record.get('method')!='securesphere'
            or original.get('outcome')!='operational_error' or original.get('detected') is not None
            or record.get('outcome')!='security_detected' or record.get('detected') is not True
            or record.get('caught_stage')!='signing' or record.get('gate_decision')!='deny'):
        raise ValueError('Unsupported classification correction.')
    reason=artifact_native_proof(record,original_path.parent)
    if record.get('reason_codes')!=sorted(set(original.get('reason_codes',[]))|{reason}):
        raise ValueError('Classification correction must preserve all native reasons.')
    correction=record.get('classification_correction',{})
    expected={'original_outcome':original.get('outcome'),'original_detected':original.get('detected'),
              'original_caught_stage':original.get('caught_stage'),'native_rejection_reason':reason}
    if (not isinstance(correction,dict) or set(correction)!=set(expected)|{'reason'}
            or not isinstance(correction.get('reason'),str) or not correction['reason'].strip()
            or any(correction.get(key)!=value for key,value in expected.items())):
        raise ValueError('Classification correction explanation does not match the original and native evidence.')
    return original_path.parent


def audit_record(row,raw):
    if set(row)!=set(RESULT_FIELDS):raise ValueError('Unexpected or missing observation CSV columns.')
    path=record_path(raw,row['raw_record'])
    record=load(path)
    if not isinstance(record,dict):raise ValueError('Raw record must be an object.')
    for key in RESULT_FIELDS:
        if key in {'detected','reason_codes','total_seconds'}:continue
        if str(row[key])!=str(record.get(key,'')):raise ValueError('CSV/raw identity mismatch: '+key)
    if type(record.get('replicate')) is not int or record['replicate']<1:
        raise ValueError('A recorded repetition must have a positive integer identity.')
    if record.get('detected') is not None and type(record['detected']) is not bool:
        raise ValueError('Raw detection must be a boolean or unavailable.')
    expected='' if record.get('detected') is None else str(record['detected']).lower()
    if row['detected']!=expected:raise ValueError('CSV/raw detection mismatch.')
    reasons=record.get('reason_codes',[])
    if not isinstance(reasons,list) or not all(isinstance(item,str) for item in reasons):
        raise ValueError('Native reason codes must remain a list of strings.')
    if row['reason_codes']!=';'.join(reasons):raise ValueError('CSV/raw reason mismatch.')
    recorded=record.get('total_seconds')
    if recorded is None:
        if row['total_seconds']!='':raise ValueError('An unavailable duration cannot acquire a CSV measurement.')
    else:
        if row['total_seconds']=='' or measured_seconds(row['total_seconds'])!=measured_seconds(recorded):
            raise ValueError('Invalid or mismatched actual trial duration.')
    folder=native_record_folder(record,raw,path.parent)
    if row['method']=='securesphere' and record.get('detected') is True:
        pipeline=load(folder/'pipeline-result.json') if (folder/'pipeline-result.json').exists() else {}
        evidence={item['stage']:item for item in pipeline.get('evidence',[])}
        kind=row['kind']
        if kind=='vulnerable_dependency':
            findings=evidence['dependency']['details']['findings']
            if not any(f.get('package','').lower()=='jinja2' and f.get('version')=='3.1.2' and f.get('advisory_ids') for f in findings):
                raise ValueError('Dependency detection does not establish the declared seeded package.')
        elif kind=='vulnerable_image':
            findings=evidence['container']['details']['findings']
            if not any(f.get('PkgName','').lower()=='django' and f.get('InstalledVersion') in {'2.2','2.2.0'} and f.get('Severity') in {'HIGH','CRITICAL'} for f in findings):
                raise ValueError('Image detection does not establish a HIGH/CRITICAL finding for the declared seed.')
        elif kind=='tampered_artifact':
            artifact_native_proof(record,folder)
        elif kind=='committed_secret':
            reports=[load(path) for path in folder.glob('*raw-gitleaks.json')]
            if not any(isinstance(report,list) and any(str(f.get('File','')).endswith('seeded-secret.env') for f in report) for report in reports):
                raise ValueError('The redacted native report does not identify the seeded file.')
        elif kind=='digest_mismatch':
            admission=load(folder/'admission-result.json')
            if 'image_digest_not_approved' not in admission['policy_evaluation']['reasons']:
                raise ValueError('The native admission policy did not reject the changed digest.')
        elif kind=='unpinned_requirements':
            if record['caught_stage']!='input_validation' or record['gate_decision']!='input_rejected':
                raise ValueError('The unpinned input was not rejected at its actual pre-OPA boundary.')
    return record


def stage_identity(row):
    if set(row)!=set(STAGE_FIELDS):raise ValueError('Unexpected or missing stage CSV columns.')
    if not isinstance(row['stage'],str) or not row['stage']:
        raise ValueError('A stage invocation requires its actual stage identity.')
    return tuple(str(row[key]) for key in STAGE_FIELDS if key!='duration_seconds')+(measured_seconds(row['duration_seconds']),)


def audit_stage_rows(timings,records):
    """Match every invocation, including repeated stages, to the saved raw data."""
    expected=Counter()
    for record in records:
        if not isinstance(record.get('stage_timings'),list):raise ValueError('Raw stage observations must be a list.')
        for stage in record['stage_timings']:
            item={key:str(record.get(key,'')) for key in STAGE_FIELDS if key not in {'stage','duration_seconds'}}
            item.update(stage=stage.get('stage'),duration_seconds=stage.get('duration_seconds'))
            expected[stage_identity(item)]+=1
    actual=Counter(stage_identity(row) for row in timings)
    if actual!=expected:
        raise ValueError('Stage CSV does not exactly match the actual raw stage invocations.')


def audit_cohort(observed,timings,raw):
    identities={row.get('experiment_id') for row in observed}
    if len(identities)!=1 or not next(iter(identities)):
        raise ValueError('Audit one unpooled experiment.')
    identity=next(iter(identities))
    if not isinstance(identity,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',identity):
        raise ValueError('Invalid recorded experiment identity.')
    context=load(raw/identity/'experiment.json')
    expected=context.get('runs_per_scenario')
    scenarios=context.get('scenario_ids')
    if (context.get('experiment_id')!=identity or context.get('smoke')
            or type(expected) is not int or expected<5 or not isinstance(scenarios,list)
            or not scenarios or not all(isinstance(item,str) and item for item in scenarios)
            or len(set(scenarios))!=len(scenarios)):
        raise ValueError('Invalid or diagnostic experiment context; a declared repeated cohort is required.')
    records=[audit_record(row,raw) for row in observed]
    seen=set();inputs=defaultdict(set)
    for record in records:
        key=(record['scenario'],record['method'],record['replicate'])
        if (record['scenario'] not in scenarios or record['method'] not in {'baseline','securesphere'}
                or record['replicate'] not in range(1,expected+1) or key in seen):
            raise ValueError('Unexpected or duplicated scenario, method or repetition.')
        seen.add(key);inputs[record['scenario']].add((record['kind'],record['commit']))
    required={(scenario,method,replicate) for scenario in scenarios
              for method in ('baseline','securesphere') for replicate in range(1,expected+1)}
    if seen!=required or any(len(values)!=1 for values in inputs.values()):
        raise ValueError('The declared paired repetitions and unchanged fixture inputs must all be recorded.')
    audit_stage_rows(timings,records)
    return context,records


def display(value):return 'N/A' if value is None else f'{value:.6f}'


def write_csv(path,records,fields):
    with path.open('w',newline='',encoding='utf-8') as stream:
        writer=csv.DictWriter(stream,fieldnames=fields);writer.writeheader();writer.writerows(records)


def main():
    root=Path(__file__).resolve().parent
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--results',type=Path,default=root/'results.csv')
    parser.add_argument('--stages',type=Path,default=root/'stage_timings.csv')
    parser.add_argument('--raw-root',type=Path,default=root.parent/'docs/evaluation/raw')
    args=parser.parse_args()
    observed=rows(args.results);timings=rows(args.stages)
    context,records=audit_cohort(observed,timings,args.raw_root)
    identity=context['experiment_id']
    groups=defaultdict(list);pairs=defaultdict(dict)
    for record in records:
        groups[(record['scenario'],record['method'])].append(record)
        pairs[(record['scenario'],record['replicate'])][record['method']]=record
    expected=context['runs_per_scenario']
    for scenario in context['scenario_ids']:
        for method in ('baseline','securesphere'):
            sample=groups[(scenario,method)]
            if len(sample)!=expected or len({row['replicate'] for row in sample})!=expected:
                raise ValueError('Not every declared repetition was recorded: '+scenario+'/'+method)
    deltas=defaultdict(list)
    for (scenario,replicate),pair in pairs.items():
        if set(pair)!={'baseline','securesphere'} or pair['baseline']['commit']!=pair['securesphere']['commit']:
            raise ValueError('Paired methods must use the same actual fixture commit.')
        if (pair['baseline']['outcome']=='completed' and pair['securesphere'].get('detected') is not None):
            deltas[scenario].append(pair['securesphere']['total_seconds']-pair['baseline']['total_seconds'])
    overhead=[{'scenario':scenario,**metric(values),'interpretation':'elapsed difference; early blocking includes avoided later work'} for scenario,values in deltas.items()]
    trial_stages=defaultdict(float)
    for row in timings:
        seconds=float(row['duration_seconds'])
        if not math.isfinite(seconds) or seconds<0:raise ValueError('Invalid measured stage time.')
        trial_stages[(row['scenario'],row['method'],row['stage'],row['replicate'])]+=seconds
    stage_groups=defaultdict(list)
    for (scenario,method,stage,replicate),seconds in trial_stages.items():
        if pairs[(scenario,int(replicate))][method].get('detected') is not None:
            stage_groups[(scenario,method,stage)].append(seconds)
    stage_stats=[{'scenario':scenario,'method':method,'stage':stage,'nested':stage.startswith('profile_detail:'),**metric(values)} for (scenario,method,stage),values in sorted(stage_groups.items())]
    out=args.results.parent
    write_csv(out/'paired_overhead.csv',overhead,['scenario','n','mean','min','max','sample_stddev','interpretation'])
    write_csv(out/'stage_statistics.csv',stage_stats,['scenario','method','stage','nested','n','mean','min','max','sample_stddev'])
    lines=['<!-- BEGIN DERIVED PAIRED ANALYSIS -->','', '## Paired elapsed differences by scenario','',
        '| Scenario | Paired observations | Mean (s) | Min (s) | Max (s) | Sample std dev (s) |',
        '| --- | ---: | ---: | ---: | ---: | ---: |']
    for item in overhead:
        lines.append('| '+item['scenario']+' | '+str(item['n'])+' | '+' | '.join(display(item[k]) for k in ('mean','min','max','sample_stddev'))+' |')
    lines+=['','These differences subtract the paired plain-pipeline total from SecureSphere total. An early denial avoids later work; a negative difference is not evidence of a faster successful secure release. Only the completed clean control compares completed paths.','',
        'Per-scenario stage totals, including mean/min/max/sample standard deviation, are in [stage_statistics.csv](stage_statistics.csv). Repeated policy/input-validation calls are summed within each trial before aggregating across repetitions. `profile_detail:*` rows are nested in baseline `build_profile` and must not be added again. No missing/unexecuted stage is assigned zero time.','',
        '## Measured charts','','![Measured detection comparison](charts/detection_comparison.png)','',
        '![Paired clean-control overhead components](charts/per_stage_overhead.png)','',
        'The chart distinguishes added checks from differences in common build/image work. Component mappings are explicit in the saved plot provenance; remaining time is orchestration/persistence residual, not a separately isolated microbenchmark.','',
        '## Data audit','','Every CSV observation and stage invocation was matched against its saved actual raw record, including classification fields, repetition, fixture commit, total duration and repeated-call multiplicity. Positive dependency/image detections were checked against the declared seeded package and version, including HIGH/CRITICAL image severity. Explicit artifact classification corrections, if present, retain the original raw record hash and unchanged native signing result, denied gate, input identities and measured timings. Credential redaction does not change observed counts. Raw source-audit and failed/interrupted diagnostic runs remain available and are excluded from this final cohort.','',
        'These timings belong to the frozen Phase 1 images and collector identity in the experiment metadata. Later implementation changes are not silently included in those measurements. A separate saved platform-history audit flagged public Python image verification-key fingerprints in native scanner metadata; this demonstrates why the small no-seeded-problem control does not establish general specificity. See [data provenance](../docs/evaluation/data-provenance.md) for the actual audit, retained diagnostic attempts and classification correction.','',
        'Additional reproduction step after collecting trials: `python evaluation/analyze_results.py`. Then generate the charts with `python evaluation/plot_results.py` in an environment containing the recorded plotting dependencies.','']
    target=out/'results.md';original=target.read_text(encoding='utf-8').split('<!-- BEGIN DERIVED PAIRED ANALYSIS -->')[0].rstrip()
    target.write_text(original+'\n\n'+'\n'.join(lines),encoding='utf-8')
    provenance={'command':sys.argv,'experiment_id':identity,'actual_records_audited':len(records),
        'stage_invocations_audited':len(timings),
        'classification_corrections_audited':sum('original_record' in record for record in records),
        'raw_record_file_identities':[{'path':record['raw_record'],
            'sha256':hashlib.sha256(record_path(args.raw_root,record['raw_record']).read_bytes()).hexdigest()}
            for record in records],
        'results_csv_sha256':hashlib.sha256(args.results.read_bytes()).hexdigest(),
        'stage_timings_csv_sha256':hashlib.sha256(args.stages.read_bytes()).hexdigest(),
        'paired_scenario_elapsed_differences':overhead,'scenario_stage_statistics':stage_stats,
        'unavailable_records':sum(record.get('detected') is None for record in records),
        'unexpected_control_signals':sum(record['kind']=='clean' and record.get('detected') is True for record in records)}
    (args.raw_root/identity/'derived-analysis.json').write_text(json.dumps(provenance,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'experiment_id':identity,'records_audited':len(records),'unavailable_records':provenance['unavailable_records'],'unexpected_control_signals':provenance['unexpected_control_signals']}))
    return 0


if __name__=='__main__':raise SystemExit(main())
