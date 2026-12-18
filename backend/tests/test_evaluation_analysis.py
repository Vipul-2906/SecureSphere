"""Synthetic accounting fixtures, never claimed as live experiment evidence."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


@pytest.fixture
def analysis():
    path=Path(__file__).resolve().parents[2]/'evaluation/analyze_results.py'
    spec=importlib.util.spec_from_file_location('securesphere_evaluation_analysis_test',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')


def raw_trial(raw,*,method='securesphere',replicate=1,scenario='clean',kind='clean'):
    relative=f'experiment-unit/{scenario}/{replicate}/{method}/record.json'
    record={'experiment_id':'experiment-unit','scenario':scenario,'kind':kind,'replicate':replicate,
        'method':method,'commit':'a'*40,'outcome':'completed','detected':False,'caught_stage':'',
        'gate_decision':'allow' if method=='securesphere' else 'not_configured','reason_codes':[],
        'run_id':'run-'+'b'*12 if method=='securesphere' else '', 'raw_record':relative,
        'total_seconds':3.0,'observed_at':'2026-12-07T00:00:00+00:00',
        'stage_timings':[{'stage':'policy','duration_seconds':0.25},
                         {'stage':'policy','duration_seconds':0.25},
                         {'stage':'build','duration_seconds':1.5}]}
    save(raw/relative,record)
    return record


def csv_row(record):
    return {key:str(record.get(key,'')) for key in
            ('experiment_id','scenario','kind','replicate','method','outcome','caught_stage',
             'gate_decision','commit','run_id','raw_record')} | {
        'detected':'' if record['detected'] is None else str(record['detected']).lower(),
        'reason_codes':';'.join(record['reason_codes']),
        'total_seconds':'' if record['total_seconds'] is None else str(record['total_seconds'])}


def csv_stages(record):
    return [{key:str(record[key]) for key in ('experiment_id','scenario','replicate','method','raw_record')}
            | {'stage':item['stage'],'duration_seconds':str(item['duration_seconds'])}
            for item in record['stage_timings']]


def test_all_result_columns_are_checked_against_the_raw_observation(analysis,tmp_path):
    record=raw_trial(tmp_path)
    assert analysis.audit_record(csv_row(record),tmp_path)==record


@pytest.mark.parametrize('field',[
    'experiment_id','scenario','kind','replicate','method','outcome','caught_stage',
    'gate_decision','commit','run_id','reason_codes','detected',
])
def test_changed_csv_identity_or_classification_is_rejected(analysis,tmp_path,field):
    record=raw_trial(tmp_path);row=csv_row(record);row[field]='changed'
    with pytest.raises(ValueError):analysis.audit_record(row,tmp_path)


@pytest.mark.parametrize('duration',['','nan','inf','-1','3.00001'])
def test_missing_nonfinite_negative_or_changed_total_is_not_a_measurement(analysis,tmp_path,duration):
    record=raw_trial(tmp_path);row=csv_row(record);row['total_seconds']=duration
    with pytest.raises(ValueError):analysis.audit_record(row,tmp_path)


def test_unavailable_duration_remains_unavailable_in_csv(analysis,tmp_path):
    record=raw_trial(tmp_path);record.update(outcome='not_run',detected=None,total_seconds=None,stage_timings=[])
    save(tmp_path/record['raw_record'],record)
    row=csv_row(record)
    assert analysis.audit_record(row,tmp_path)['total_seconds'] is None
    row['total_seconds']='0'
    with pytest.raises(ValueError):analysis.audit_record(row,tmp_path)


def test_missing_csv_column_and_outside_raw_path_are_rejected(analysis,tmp_path):
    record=raw_trial(tmp_path);row=csv_row(record);row.pop('run_id')
    with pytest.raises(ValueError):analysis.audit_record(row,tmp_path)
    with pytest.raises(ValueError):analysis.record_path(tmp_path,'../other/record.json')


def test_repeated_equal_stage_invocations_keep_their_actual_multiplicity(analysis,tmp_path):
    record=raw_trial(tmp_path)
    analysis.audit_stage_rows(csv_stages(record),[record])


@pytest.mark.parametrize('mutation',[
    'missing_call','extra_call','changed_duration','different_experiment','different_repetition',
    'different_method','different_raw_record','negative_duration','nonfinite_duration',
])
def test_stage_csv_must_match_every_actual_raw_invocation(analysis,tmp_path,mutation):
    record=raw_trial(tmp_path);rows=csv_stages(record)
    if mutation=='missing_call':rows.pop()
    elif mutation=='extra_call':rows.append(deepcopy(rows[0]))
    elif mutation=='changed_duration':rows[0]['duration_seconds']='0.5'
    elif mutation=='different_experiment':rows[0]['experiment_id']='stale-other-experiment'
    elif mutation=='different_repetition':rows[0]['replicate']='2'
    elif mutation=='different_method':rows[0]['method']='baseline'
    elif mutation=='different_raw_record':rows[0]['raw_record']='elsewhere/record.json'
    elif mutation=='negative_duration':rows[0]['duration_seconds']='-1'
    elif mutation=='nonfinite_duration':rows[0]['duration_seconds']='nan'
    with pytest.raises(ValueError):analysis.audit_stage_rows(rows,[record])


def cohort(raw):
    context={'experiment_id':'experiment-unit','runs_per_scenario':5,'scenario_ids':['clean'],'smoke':False}
    save(raw/'experiment-unit/experiment.json',context)
    records=[raw_trial(raw,method=method,replicate=replicate)
             for replicate in range(1,6) for method in ('baseline','securesphere')]
    return context,records,[csv_row(record) for record in records],[row for record in records for row in csv_stages(record)]


def test_cohort_matches_repeated_paired_inputs_and_stage_records(analysis,tmp_path):
    context,records,rows,stages=cohort(tmp_path)
    audited_context,audited_records=analysis.audit_cohort(rows,stages,tmp_path)
    assert audited_context==context and audited_records==records


@pytest.mark.parametrize('mutation',['duplicate_trial','missing_trial','undeclared_scenario','changed_fixture_commit','stale_stage_file'])
def test_cohort_rejects_pooling_duplicates_or_changed_input(analysis,tmp_path,mutation):
    context,records,rows,stages=cohort(tmp_path)
    if mutation=='duplicate_trial':rows.append(deepcopy(rows[0]))
    elif mutation=='missing_trial':rows.pop()
    elif mutation=='undeclared_scenario':
        record=records[0];record['scenario']='extra';save(tmp_path/record['raw_record'],record);rows[0]=csv_row(record)
    elif mutation=='changed_fixture_commit':
        record=records[0];record['commit']='c'*40;save(tmp_path/record['raw_record'],record);rows[0]=csv_row(record)
    else:
        for row in stages:row['experiment_id']='another-cohort'
    with pytest.raises(ValueError):analysis.audit_cohort(rows,stages,tmp_path)


def corrected_artifact(raw,reason):
    original=raw_trial(raw,scenario='tampered_artifact',kind='tampered_artifact')
    original.update(outcome='operational_error',detected=None,caught_stage='',gate_decision='deny',
                    reason_codes=['artifact_signatures_not_verified','failed_stage:signing'])
    original_path=raw/original['raw_record'];save(original_path,original)
    before,after='d'*64,'e'*64
    signing={'stage':'signing','status':'fail','details':{'rejection_reason':reason}}
    pipeline={'policy_decision':'deny','evidence':[{'stage':'build','status':'pass',
        'details':{'artifacts':[{'sha256':before}]}},signing],
        'policy_evaluations':[{'stage':'signing','decision':'deny','reasons':['failed_stage:signing']}]}
    observation={'stage':'signing','result':signing,'controlled_mutation':{'before_sha256':before,'after_sha256':after}}
    save(original_path.parent/'pipeline-result.json',pipeline)
    save(original_path.parent/'real-stage-observations.json',[observation])
    corrected=deepcopy(original)
    corrected.update(outcome='security_detected',detected=True,caught_stage='signing',
        reason_codes=sorted(set(original['reason_codes'])|{reason}),
        raw_record='experiment-unit/accounting-correction/tampered_artifact/1/securesphere/record.json',
        original_record=original['raw_record'],
        original_record_sha256=hashlib.sha256(original_path.read_bytes()).hexdigest(),
        classification_revision='artifact-integrity-accounting-v1',
        classification_correction={'reason':'The prior classifier omitted this native integrity rejection.',
            'original_outcome':original['outcome'],'original_detected':original['detected'],
            'original_caught_stage':original['caught_stage'],'native_rejection_reason':reason})
    save(raw/corrected['raw_record'],corrected)
    return original,corrected,pipeline,observation


@pytest.mark.parametrize('reason',['artifact_size_mismatch','artifact_digest_mismatch'])
def test_explicit_correction_resolves_unchanged_native_size_or_digest_proof(analysis,tmp_path,reason):
    original,corrected,unused,observation=corrected_artifact(tmp_path,reason)
    audited=analysis.audit_record(csv_row(corrected),tmp_path)
    assert audited['detected'] is True and audited['total_seconds']==original['total_seconds']
    analysis.audit_stage_rows(csv_stages(corrected),[audited])
    assert json.loads((tmp_path/original['raw_record']).read_text())==original


@pytest.mark.parametrize('mutation',[
    'total','stage_timings','run_id','gate_decision','native_reason_removed','unknown_field',
    'wrong_revision','original_changed','unchanged_artifact','gate_allowed','wrong_explanation',
])
def test_correction_cannot_rewrite_observations_or_invent_native_detection(analysis,tmp_path,mutation):
    original,corrected,pipeline,observation=corrected_artifact(tmp_path,'artifact_size_mismatch')
    folder=(tmp_path/original['raw_record']).parent
    if mutation=='total':corrected['total_seconds']+=1
    elif mutation=='stage_timings':corrected['stage_timings'][0]['duration_seconds']+=1
    elif mutation=='run_id':corrected['run_id']='run-'+'f'*12
    elif mutation=='gate_decision':corrected['gate_decision']='allow'
    elif mutation=='native_reason_removed':corrected['reason_codes']=['artifact_size_mismatch']
    elif mutation=='unknown_field':corrected['invented_measurement']=1
    elif mutation=='wrong_revision':corrected['classification_revision']='unrecognized'
    elif mutation=='original_changed':
        original['total_seconds']+=1;save(tmp_path/original['raw_record'],original)
    elif mutation=='unchanged_artifact':
        observation['controlled_mutation']['after_sha256']=observation['controlled_mutation']['before_sha256']
        save(folder/'real-stage-observations.json',[observation])
    elif mutation=='gate_allowed':
        pipeline['policy_decision']='allow';save(folder/'pipeline-result.json',pipeline)
    else:corrected['classification_correction']['original_outcome']='completed'
    save(tmp_path/corrected['raw_record'],corrected)
    with pytest.raises(ValueError):analysis.audit_record(csv_row(corrected),tmp_path)
