"""Local Kind admission/runtime wiring; all commands target our own named cluster."""
from copy import deepcopy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import re
import subprocess
import sys
import time
import urllib.request
from urllib.parse import urlsplit, urlunsplit, urlencode

from local_stack import (PROJECT, VERSION, COMPOSE_PROJECT, command, private_write, write_json,
    inspect, image_id, api_env, api_request, openssl_path, read_settings, service_container, shared_network)

CLUSTER = 'securesphere-integration'
NODE = CLUSTER + '-control-plane'
REGISTRY = 'securesphere-integration-registry'
PORT = 15010
NAMESPACE = 'securesphere-workloads'
NODE_IMAGE = 'kindest/node:v1.34.0@sha256:7416a61b42b1662ca6ca89f02028ac133a309a2a30ba309614e8ec94d976dc5a'
REGISTRY_IMAGE = 'registry@sha256:29172d09b5bc18e830ee72cb587f969766f6305b479daacab52575e1bbc27469'


def owned_container(name):
    r = inspect(name)
    labels = r.get('Config', {}).get('Labels') or {}
    if name == NODE:
        owned = labels.get('io.x-k8s.kind.cluster') == CLUSTER
    elif name == REGISTRY:
        owned = labels.get('securesphere.local') == CLUSTER
    else: raise ValueError('Unexpected local resource')
    if not owned or not re.fullmatch(r'[a-f0-9]{64}', r.get('Id', '')) or r.get('Name') != '/' + name:
        raise RuntimeError('Local cluster resource ownership does not match this integration.')
    if name == REGISTRY and r.get('NetworkSettings', {}).get('Ports', {}).get('5000/tcp') != [
            {'HostIp': '127.0.0.1', 'HostPort': str(PORT)}]:
        raise RuntimeError('The integration registry does not use its dedicated loopback port.')
    return r


def optional_owned_container(name):
    names = command(['docker', 'ps', '--all', '--format', '{{.Names}}']).splitlines()
    return owned_container(name) if name in names else None


def validate_cluster_state(state, *, required=False):
    read_settings(state)
    path = state / 'cluster.json'
    if not path.exists():
        if required:
            raise ValueError('The dedicated integration cluster has not been provisioned.')
        return
    config = json.loads(path.read_text(encoding='utf-8'))
    if any(config.get(key) != value for key, value in {'name': CLUSTER, 'node': NODE,
            'registry': REGISTRY, 'project': COMPOSE_PROJECT, 'port': PORT, 'namespace': NAMESPACE}.items()):
        raise ValueError('Cluster state belongs to another installation; it will not be adopted or modified.')


def kubectl(*args, input=None, timeout=300, allow_failure=False):
    node = owned_container(NODE)
    call = ['docker', 'exec', '-i', node['Id'], 'kubectl', '--kubeconfig=/etc/kubernetes/admin.conf', *args]
    if allow_failure:
        return subprocess.run(call, input=input, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
    return command(call, input=input, timeout=timeout)


def kind_tool(state):
    if os.name != 'nt':
        import shutil
        tool=shutil.which('kind')
        if not tool or not command([tool,'version']).startswith('kind v0.33.0 '):
            raise RuntimeError('Install official Kind 0.33.0 before using the local cluster on Linux.')
        return tool
    tool=state/'tools/kind.exe';tool.parent.mkdir(exist_ok=True)
    expected='4b22adaa135368c5a465d56bbd8e520cbea87272a06ca00b6078e7b81515c9fc'
    if not tool.exists():
        with urllib.request.urlopen('https://kind.sigs.k8s.io/dl/v0.33.0/kind-windows-amd64',timeout=60) as response:
            data=response.read(32*1024*1024)
        if hashlib.sha256(data).hexdigest()!=expected:raise RuntimeError('Kind checksum mismatch')
        tool.write_bytes(data)
    if hashlib.sha256(tool.read_bytes()).hexdigest()!=expected:raise RuntimeError('Kind checksum mismatch')
    return str(tool)


def push(image, tag):
    owned_container(REGISTRY)
    if not tag.startswith(f'localhost:{PORT}/securesphere/'):
        raise ValueError('Images must target only the dedicated integration registry.')
    command(['docker','image','tag',image,tag])
    command(['docker','image','push','--platform','linux/amd64',tag])
    repository=tag.split('/',1)[1].rsplit(':',1)[0]
    request=urllib.request.Request(f'http://127.0.0.1:{PORT}/v2/{repository}/manifests/{tag.rsplit(":",1)[1]}',
        headers={'Accept':'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'})
    with urllib.request.urlopen(request,timeout=10) as response:
        data=response.read(1024*1024);digest=response.headers['Docker-Content-Digest']
    assert digest=='sha256:'+hashlib.sha256(data).hexdigest()
    return 'localhost:'+str(PORT)+'/'+repository+'@'+digest


def cluster(state):
    validate_cluster_state(state)
    api, values = api_env(state)
    db = service_container('db')
    for container, service in ((api, 'api'), (db, 'db')):
        labels = container.get('Config', {}).get('Labels') or {}
        if (labels.get('com.docker.compose.project') != COMPOSE_PROJECT
                or labels.get('com.docker.compose.service') != service
                or not container.get('State', {}).get('Running')):
            raise RuntimeError('Cluster provisioning requires this integration\'s running API and database.')
    network = shared_network(api, db)
    db_ip = str(ipaddress.ip_address(db['NetworkSettings']['Networks'][network]['IPAddress']))
    print('Preparing a separate local Kind admission/runtime cluster...',flush=True)
    registry = optional_owned_container(REGISTRY)
    if registry is not None:
        if not registry['State']['Running']:command(['docker','start',registry['Id']])
    else:
        command(['docker','run','-d','--name',REGISTRY,'--label','securesphere.local='+CLUSTER,
            '--restart','unless-stopped','-p',f'127.0.0.1:{PORT}:5000',REGISTRY_IMAGE])
    control_image=push(image_id('securesphere-integration-api:'+VERSION),f'localhost:{PORT}/securesphere/control:{VERSION}')
    role_file=state/'monitor-role.json'
    if not role_file.exists():
        password=secrets.token_hex(32)
        sql="""SELECT count(*) FROM pg_roles WHERE rolname='securesphere_local_monitor';"""
        count=command(['docker','exec','-i',db['Id'],'psql','-U','postgres','-d','securesphere','-tA'],input=sql)
        if count!='0':raise RuntimeError('Monitor role exists without matching private state; refusing to reset its password.')
        sql="CREATE ROLE securesphere_local_monitor LOGIN PASSWORD '"+password+"';\n"
        sql+='GRANT USAGE ON SCHEMA public TO securesphere_local_monitor;\n'
        sql+='GRANT SELECT ON pipeline_runs,evidence_records,policy_decisions,policy_decision_evidence,audit_events TO securesphere_local_monitor;\n'
        sql+='GRANT INSERT ON evidence_records,policy_decisions,policy_decision_evidence,audit_events TO securesphere_local_monitor;\n'
        sql+='GRANT UPDATE(finalized_at) ON policy_decisions TO securesphere_local_monitor;\n'
        command(['docker','exec','-i',db['Id'],'psql','-U','postgres','-d','securesphere','-v','ON_ERROR_STOP=1'],input=sql)
        write_json(role_file,{'password':password})
    password=json.loads(role_file.read_text(encoding='utf-8'))['password']
    database='postgresql+psycopg://securesphere_local_monitor:'+password+'@'+db_ip+':5432/securesphere'
    private_write(state/'cluster-database-url.txt',database+'\n')
    from prepare_kind import prepare as admission_prepare
    from prepare_runtime import prepare as runtime_prepare
    os.environ['PATH']=str(Path(openssl_path()).parent)+os.pathsep+os.environ.get('PATH','')
    if not (state/'admission').exists():
        admission_prepare(state/'admission',control_image,NODE_IMAGE,state/'cluster-database-url.txt',CLUSTER)
    else:
        # Keep CA/API-server bearer identity stable; refresh the operator image/database Secret.
        document=json.loads((state/'admission/bootstrap.json').read_text())
        for item in document['items']:
            if item['kind']=='Deployment':item['spec']['template']['spec']['containers'][0]['image']=control_image
            if item['kind']=='Secret' and item['metadata']['name']=='admission-config':item['stringData']['SECURESPHERE_DATABASE_URL']=database
        write_json(state/'admission/bootstrap.json',document)
    node = optional_owned_container(NODE)
    if node is not None:
        if not node['State']['Running']:command(['docker','start',node['Id']])
    else:
        command([kind_tool(state),'create','cluster','--name',CLUSTER,'--config',state/'admission/kind-config.json',
            '--kubeconfig',state/'admission/kubeconfig','--wait','120s'],timeout=300)
    for container_name in (NODE,REGISTRY):
        container=owned_container(container_name)
        for needed in (['kind',network] if container_name==NODE else ['kind']):
            if needed not in container['NetworkSettings']['Networks']:
                command(['docker','network','connect',needed,container['Id']])
    toml=f'server = "http://localhost:{PORT}"\n[host."http://{REGISTRY}:5000"]\n  capabilities = ["pull", "resolve"]\n'
    node_id = owned_container(NODE)['Id']
    command(['docker','exec',node_id,'mkdir','-p',f'/etc/containerd/certs.d/localhost:{PORT}'])
    command(['docker','exec','-i',node_id,'tee',f'/etc/containerd/certs.d/localhost:{PORT}/hosts.toml'],input=toml)
    for _ in range(45):
        ready=kubectl('get','--raw=/readyz',timeout=10,allow_failure=True)
        if ready.returncode==0 and ready.stdout.strip()=='ok':break
        time.sleep(2)
    else:raise RuntimeError('The dedicated Kubernetes API did not become ready after startup.')
    kubectl('apply','-f',str('/dev/stdin'),input=(state/'admission/bootstrap.json').read_text())
    kubectl('-n','securesphere-system','rollout','restart','deployment/securesphere-admission')
    kubectl('-n','securesphere-system','rollout','status','deployment/securesphere-admission','--timeout=180s')
    kubectl('apply','-f','-',input=(state/'admission/webhook.json').read_text())
    if not (state/'runtime').exists():
        runtime_prepare(state/'runtime',control_image,state/'cluster-database-url.txt',CLUSTER,(NAMESPACE,))
    else:
        document=json.loads((state/'runtime/runtime-collector.json').read_text())
        for item in document['items']:
            if item['kind']=='Deployment':item['spec']['template']['spec']['containers'][0]['image']=control_image
            if item['kind']=='Secret' and 'SECURESPHERE_DATABASE_URL' in item.get('stringData',{}):item['stringData']['SECURESPHERE_DATABASE_URL']=database
        write_json(state/'runtime/runtime-collector.json',document)
    kubectl('apply','-f','-',input=(state/'runtime/runtime-collector.json').read_text())
    kubectl('-n','securesphere-system','rollout','restart','deployment/securesphere-runtime')
    kubectl('-n','securesphere-system','rollout','status','deployment/securesphere-runtime','--timeout=180s')
    kubectl('apply','-f','-',input=(state/'runtime/runtime-falco.json').read_text())
    # Reconcile the sensor too: a long-lived connection/timebase can be stale
    # after a collector rollout or a suspended Docker Desktop VM.
    kubectl('-n','securesphere-system','rollout','restart','daemonset/securesphere-falco')
    kubectl('-n','securesphere-system','rollout','status','daemonset/securesphere-falco','--timeout=180s')
    write_json(state/'cluster.json',{'name':CLUSTER,'node':NODE,'registry':REGISTRY,'project':COMPOSE_PROJECT,
        'port':PORT,'control_image':control_image,'namespace':NAMESPACE})
    print('Admission webhook and Falco collector/sensor are running on the shared evidence database.',flush=True)


def deploy(state):
    validate_cluster_state(state,required=True)
    result=json.loads((state/'last-run.json').read_text(encoding='utf-8'))
    if result['status']!='completed' or result['policy_decision']!='allow':
        raise RuntimeError('Verification denied this release. Deployment was not attempted.')
    container=next(e for e in result['evidence'] if e['stage']=='container')
    if container['status']!='pass':raise RuntimeError('Image evidence is not passing.')
    directory=(state/'images'/container['details']['image_directory']).resolve()
    if not directory.is_relative_to((state/'images').resolve()):raise RuntimeError('Invalid image archive path')
    command(['docker','image','load','--input',directory/'image.tar'])
    image=push(container['details']['image_id'],f'localhost:{PORT}/securesphere/application:{result["pipeline_run_id"]}')
    if image.split('@')[1]!=container['details']['image_manifest_digest']:
        raise RuntimeError('Registry manifest differs from the exact scanned image. Deployment was not attempted.')
    request={'pipeline_run_id':result['pipeline_run_id'],'image':image,'namespace':NAMESPACE,'dry_run':True}
    # The public preflight is reporting for operators; Kubernetes independently enforces the same authority.
    preflight=api_request('/api/v1/deployment/verify',method='POST',body=request,state=state)
    write_json(state/'last-preflight.json',preflight)
    if preflight['policy_decision']!='allow':raise RuntimeError('Admission preflight denied; inspect saved evidence.')
    workload=json.loads((PROJECT/'deployment/workload.example.json').read_text())
    workload['metadata']['name']='verified-securesphere'
    template=workload['spec']['template']
    template['metadata']['annotations']['securesphere.io/run-id']=result['pipeline_run_id']
    app=template['spec']['containers'][0];app['image']=image
    app['readinessProbe']={'httpGet':{'path':'/health','port':8000},'initialDelaySeconds':2,'periodSeconds':2}
    write_json(state/'workload.json',workload)
    kubectl('apply','--dry-run=server','-f','-',input=json.dumps(workload))
    kubectl('apply','-f','-',input=json.dumps(workload))
    kubectl('-n',NAMESPACE,'rollout','status','deployment/verified-securesphere','--timeout=180s')
    pods=json.loads(kubectl('-n',NAMESPACE,'get','pods','-l','app=verified-app','-o','json'))['items']
    live=[p for p in pods if not p['metadata'].get('deletionTimestamp') and p['status'].get('phase')=='Running']
    assert len(live)==1
    pod=live[0];observed=pod['status']['containerStatuses'][0]['imageID']
    if observed.split('@')[-1]!=image.split('@')[1]:raise RuntimeError('Observed workload digest differs from the approved image.')
    output={'run_id':result['pipeline_run_id'],'image':image,'pod':pod['metadata']['name'],'pod_uid':pod['metadata']['uid'],
        'observed_image_id':observed,'namespace':NAMESPACE,'release_trust':'not_revoked','sensor_coverage':'not_assessed'}
    write_json(state/'deployed.json',output)
    print(json.dumps(output,indent=2))


def exercise_runtime(state):
    validate_cluster_state(state,required=True)
    workload=json.loads((state/'deployed.json').read_text())
    # The local demo may be resumed after host sleep. Start with a fresh sensor
    # and leave the collector's event freshness checks fully enforced.
    kubectl('-n','securesphere-system','rollout','restart','daemonset/securesphere-falco')
    kubectl('-n','securesphere-system','rollout','status','daemonset/securesphere-falco','--timeout=180s')
    print('Executing a harmless shell in our verified application to test runtime withdrawal...',flush=True)
    kubectl('-n',NAMESPACE,'exec',workload['pod'],'--','sh','-c',':')
    for _ in range(60):
        trust=api_request('/api/v1/runtime/trust?'+urlencode({'image':workload['image']}),state=state)
        if trust['release_trust']=='untrusted':break
        time.sleep(1)
    else:raise RuntimeError('No correlated runtime revocation arrived; inspect Falco/collector logs.')
    source=json.loads((state/'workload.json').read_text())['spec']['template']
    probe={'apiVersion':'v1','kind':'Pod','metadata':deepcopy(source['metadata']),'spec':deepcopy(source['spec'])}
    probe['metadata'].update(name='blocked-'+workload['run_id'],namespace=NAMESPACE)
    response=kubectl('create','--dry-run=server','-f','-',input=json.dumps(probe),allow_failure=True)
    if response.returncode==0 or 'runtime_image_untrusted' not in response.stderr:
        raise RuntimeError('Expected admission withdrawal was not observed.')
    runtime=api_request('/api/v1/reporting/runs/'+workload['run_id']+'/evidence?stage=runtime',reporting=True,state=state)
    if not runtime['items']:raise RuntimeError('Runtime evidence missing despite revocation.')
    output={**workload,'release_trust':'untrusted','runtime_evidence_ids':[r['evidence_id'] for r in runtime['items']],
            'subsequent_admission':'denied runtime_image_untrusted','runtime_trigger':'real harmless shell syscall'}
    write_json(state/'runtime-proof.json',output)
    print(json.dumps(output,indent=2))


def stop_cluster(state):
    validate_cluster_state(state)
    if (state/'cluster.json').exists():
        # Validate both identities before stopping either resource.
        owned = [owned_container(name) for name in (NODE, REGISTRY)]
        for container in owned:
            command(['docker','stop',container['Id']])
