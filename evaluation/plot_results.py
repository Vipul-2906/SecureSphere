"""Plot measured evaluation CSV files. Missing measurements never become zeros."""
import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import sys
import tempfile

from analyze_results import audit_cohort, audit_record, audit_stage_rows


def read_rows(path):
    with path.open(encoding='utf-8', newline='') as source:
        return list(csv.DictReader(source))


def number(value):
    result=float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError('Measured durations must be finite and nonnegative.')
    return result


def summary(values):
    return {'n':len(values),'mean':statistics.mean(values) if values else None,
        'min':min(values) if values else None,'max':max(values) if values else None,
        'sample_stddev':statistics.stdev(values) if len(values)>1 else None}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    directory=Path(__file__).resolve().parent
    parser.add_argument('--results',type=Path,default=directory/'results.csv')
    parser.add_argument('--stages',type=Path,default=directory/'stage_timings.csv')
    parser.add_argument('--output',type=Path,default=directory/'charts')
    parser.add_argument('--raw-root',type=Path,default=directory.parent/'docs/evaluation/raw')
    args=parser.parse_args()
    rows=read_rows(args.results);stages=read_rows(args.stages)
    if not rows:raise ValueError('No observed trial records; charts cannot invent an experiment.')
    experiment_ids=list(dict.fromkeys(row['experiment_id'] for row in rows))
    if len(experiment_ids)!=1:raise ValueError('Plot one experiment at a time; do not pool different environments silently.')
    context=args.raw_root/experiment_ids[0]/'experiment.json'
    if not context.is_file():raise ValueError('Plotting requires the actual recorded experiment context.')
    smoke=json.loads(context.read_text(encoding='utf-8')).get('smoke',False)
    if smoke:
        records=[audit_record(row,args.raw_root) for row in rows]
        audit_stage_rows(stages,records)
    else:
        audit_cohort(rows,stages,args.raw_root)
    prefix='SMOKE / diagnostic only: ' if smoke else ''
    if not os.environ.get('MPLCONFIGDIR'):
        cache=Path(tempfile.gettempdir())/'securesphere-evaluation-matplotlib'
        cache.mkdir(parents=True,exist_ok=True)
        os.environ['MPLCONFIGDIR']=str(cache)
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.ticker import MaxNLocator
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,
        'axes.spines.right':False,'axes.titleweight':'bold','savefig.dpi':180})
    args.output.mkdir(parents=True,exist_ok=True)
    scenarios=list(dict.fromkeys(row['scenario'] for row in rows))
    methods=('baseline','securesphere')
    colors={'baseline':'#93a4ad','securesphere':'#137d80'}
    labels={'baseline':'Plain baseline','securesphere':'SecureSphere'}
    detection={}
    fig,ax=plt.subplots(figsize=(max(10,len(scenarios)*1.55),5.8),layout='constrained')
    for index,method in enumerate(methods):
        heights=[];positions=[];available=[]
        for scenario_index,scenario in enumerate(scenarios):
            samples=[row for row in rows if row['scenario']==scenario and row['method']==method]
            known=[row for row in samples if row['detected'].lower() in {'true','false'}]
            detected=sum(row['detected'].lower()=='true' for row in known)
            detection[scenario+'|'+method]={'observations':len(samples),'assessable':len(known),'detected':detected,
                'excluded_unavailable':len(samples)-len(known)}
            heights.append(detected);positions.append(scenario_index+(-.19 if index==0 else .19));available.append(len(known))
        bars=ax.bar(positions,heights,width=.35,color=colors[method],label=labels[method])
        for bar,count,n in zip(bars,heights,available):
            if not n:bar.set_hatch('///');bar.set_edgecolor('#687b86');bar.set_facecolor('#e8edef')
            ax.annotate(f'{count}/{n}' if n else 'not run',xy=(bar.get_x()+bar.get_width()/2,bar.get_height()),
                xytext=(0,5),textcoords='offset points',ha='center',fontsize=9,rotation=0 if n else 90)
    ax.set_xticks(range(len(scenarios)),[value.replace('_','\n') for value in scenarios])
    ax.set_ylabel('Security-specific detections (observed trials)')
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_ylim(0,max(1,max((v['assessable'] for v in detection.values()),default=0))+1)
    ax.set_title(prefix+'Controlled fixture comparison: measured detections',loc='left',pad=15)
    ax.legend(loc='upper right',frameon=False)
    ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
    fig.supxlabel('Labels are detections / assessable trials. Infrastructure failures are excluded; clean-control detections require review.',fontsize=9)
    for extension in ('png','svg'):fig.savefig(args.output/('detection_comparison.'+extension))
    plt.close(fig)

    clean={row['scenario'] for row in rows if row['kind']=='clean'}
    by_pair={}
    for row in rows:
        if row['scenario'] in clean:
            by_pair.setdefault((row['experiment_id'],row['scenario'],row['replicate']),{})[row['method']]=row
    paired={key:pair for key,pair in by_pair.items() if all(method in pair and pair[method]['outcome']=='completed' for method in methods)}
    totals=[number(pair['securesphere']['total_seconds'])-number(pair['baseline']['total_seconds']) for pair in paired.values()]
    per_stage={};actual={}
    # A stage may be called repeatedly (e.g. policy or input validation); first
    # sum its actual invocations within each trial, then aggregate across trials.
    for row in stages:
        key=(row['experiment_id'],row['scenario'],row['replicate'])
        if key in paired and not row['stage'].startswith('profile_detail:'):
            group=actual.setdefault((key,row['method']),{})
            group[row['stage']]=group.get(row['stage'],0.)+number(row['duration_seconds'])
    for key in paired:
        secure=actual.get((key,'securesphere'),{});baseline=actual.get((key,'baseline'),{})
        for stage,value in secure.items():
            if stage not in {'build','container'}:per_stage.setdefault(stage,{})[key]=value
        if 'build' in secure and {'checkout','build_profile'}<=baseline.keys():
            per_stage.setdefault('build_delta',{})[key]=secure['build']-baseline['checkout']-baseline['build_profile']
        if 'container' in secure and 'container_build' in baseline:
            per_stage.setdefault('image_delta',{})[key]=secure['container']-baseline['container_build']-baseline.get('cleanup',0.)
        known=sum(group[key] for group in per_stage.values() if key in group)
        total=number(paired[key]['securesphere']['total_seconds'])-number(paired[key]['baseline']['total_seconds'])
        per_stage.setdefault('orchestration_residual',{})[key]=total-known
    order=['input_validation','source','dependency','sbom','build_delta','signing','image_delta','policy','deployment','orchestration_residual']
    names=sorted(per_stage,key=lambda name:order.index(name) if name in order else len(order))
    stage_stats={name:summary(list(per_stage[name].values())) for name in names}
    fig,ax=plt.subplots(figsize=(10.8,5.8),layout='constrained')
    if names:
        means=[stage_stats[name]['mean'] for name in names]
        errors=[stage_stats[name]['sample_stddev'] or 0 for name in names]
        bars=ax.bar(range(len(names)),means,yerr=errors,capsize=4,color='#137d80',width=.65)
        for bar,name,error in zip(bars,names,errors):
            bound=bar.get_height()+(error if bar.get_height()>=0 else -error)
            ax.annotate('n='+str(stage_stats[name]['n']),xy=(bar.get_x()+bar.get_width()/2,bound),
                xytext=(0,7 if bar.get_height()>=0 else -14),textcoords='offset points',ha='center',fontsize=9)
        ax.set_xticks(range(len(names)),[name.replace('_','\n') for name in names])
        ax.set_ylabel('Paired overhead component (seconds)')
        ax.axhline(0,color='#536975',linewidth=.7)
        ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
    else:
        ax.text(.5,.5,'No completed paired clean-control measurements\nNo latency or overhead is inferred.',ha='center',va='center',transform=ax.transAxes)
        ax.set_axis_off()
    ax.set_title(prefix+'Per-stage overhead: completed paired clean controls',loc='left',pad=15)
    total_stats=summary(totals)
    overhead_text=(f"Measured paired total overhead: {total_stats['mean']:.3f} s (n={total_stats['n']}). " if totals else '')
    fig.supxlabel(overhead_text+'Bars: mean; error bars: sample standard deviation.\nBuild/image bars subtract common baseline work; other bars are added checks. Residual includes orchestration/persistence.',fontsize=8.4)
    for extension in ('png','svg'):fig.savefig(args.output/('per_stage_overhead.'+extension))
    plt.close(fig)
    provenance={'command':sys.argv,'python':sys.version,'matplotlib':matplotlib.__version__,'smoke':smoke,
        'results_csv_sha256':hashlib.sha256(args.results.read_bytes()).hexdigest(),
        'stage_timings_csv_sha256':hashlib.sha256(args.stages.read_bytes()).hexdigest(),
        'detection_counts':detection,'stage_statistics':stage_stats,'paired_clean_total_overhead_seconds':total_stats,
        'methodology':'Actual CSV observations only; unavailable detections excluded; completed paired controls only. Build delta = gated build minus baseline checkout+build_profile. Image delta = gated container stage minus baseline container_build+cleanup. Other executed gated stages are added checks. Residual is paired total overhead less these observed components; component mappings and nested timings are not independent microbenchmarks.'}
    destination=args.raw_root/experiment_ids[0]/'plot-provenance.json'
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(provenance,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'charts':str(args.output),'provenance':str(destination),'paired_clean_controls':len(paired)}))
    return 0


if __name__=='__main__':raise SystemExit(main())
