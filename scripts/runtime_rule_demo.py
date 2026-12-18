"""Trigger one harmless syscall in the integration's verified, hardened Pod."""
import argparse
import json
from pathlib import Path
import sys

PROJECT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PROJECT/'deployment'))
import local_stack as stack
import local_cluster as cluster

TRIGGERS={
    'sensitive-write': "import os\ntry:\n f=os.open('/etc/shadow',os.O_WRONLY);os.close(f);raise RuntimeError('Unexpected writable sensitive file')\nexcept PermissionError: print('Expected denied write-open attempt')\nexcept OSError as e:\n if e.errno!=30: raise\n print('Expected read-only write-open attempt')",
    'token-read': "import os\ntry:\n f=os.open('/var/run/secrets/kubernetes.io/serviceaccount/token',os.O_RDONLY);os.close(f);print('Read-open only; no token bytes read')\nexcept (PermissionError,FileNotFoundError): print('Expected denied/missing token read-open attempt')",
    'tcp-connect': "import socket\ns=socket.socket();s.bind(('127.0.0.1',4444));s.listen(1)\nc=socket.create_connection(('127.0.0.1',4444));a,_=s.accept();a.close();c.close();s.close();print('Successful loopback-only TCP connection; no data sent')",
    'root-uid': "import os\ntry:\n os.setuid(0);raise RuntimeError('Unexpected privilege transition')\nexcept PermissionError: print('Expected denied root UID switch attempt')",
}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('rule',choices=TRIGGERS)
    parser.add_argument('--state-directory',type=Path,default=stack.DEFAULT_STATE)
    args=parser.parse_args()
    state=stack.validate_state(args.state_directory)
    cluster.validate_cluster_state(state,required=True)
    saved=json.loads((state/'deployed.json').read_text())
    if saved['namespace']!=cluster.NAMESPACE: raise ValueError('Foreign workload namespace.')
    pod=json.loads(cluster.kubectl('-n',cluster.NAMESPACE,'get','pod',saved['pod'],'-o','json'))
    if (pod['metadata']['uid']!=saved['pod_uid']
            or pod['metadata']['annotations'].get('securesphere.io/run-id')!=saved['run_id']):
        raise ValueError('The current Pod does not match the saved verified release.')
    app=pod['spec']['containers'][0];security=app.get('securityContext',{})
    uid=security.get('runAsUser',pod['spec'].get('securityContext',{}).get('runAsUser'))
    status=next(row for row in pod['status']['containerStatuses'] if row['name']==app['name'])
    if (uid!=10001 or not security.get('readOnlyRootFilesystem')
            or 'ALL' not in security.get('capabilities',{}).get('drop',[])
            or app['image']!=saved['image']
            or status['imageID'].split('@')[-1]!=saved['image'].split('@')[-1]):
        raise ValueError('Expected exact verified image and hardened non-root Pod.')
    print(cluster.kubectl('-n',cluster.NAMESPACE,'exec',saved['pod'],'-c',app['name'],
                         '--','python','-I','-c',TRIGGERS[args.rule]))
    print('Syscall executed. Inspect real Falco evidence and trust status; command completion alone does not establish detection.')

if __name__=='__main__':main()
