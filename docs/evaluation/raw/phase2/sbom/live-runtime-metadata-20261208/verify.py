import hashlib,json,os,shutil
from pathlib import Path
from app.services import sbom_verifier as verifier
raw=Path('/raw')
real_run=verifier._run_command
phase='matching'
def record(command,**kwargs):
 result=real_run(command,**kwargs)
 if len(command)>1 and command[1]=='scan':
  for argument in command:
   if argument.startswith(('cyclonedx-json=','spdx-json=')):
    kind,path=argument.split('=',1)
    if Path(path).is_file():shutil.copyfile(path,raw/(phase+'.'+kind+'.json'))
 return result
verifier._run_command=record
os.environ['SECURESPHERE_SBOM_SITE_PACKAGES']='/raw/inventory'
matched=verifier.verify_dependency_sbom(Path('/input/requirements.txt'),pipeline_run_id='phase2-runtime-metadata-match')
(raw/'matching-evidence.json').write_text(json.dumps(matched,indent=2)+'\n')
assert matched['status']=='pass',matched['summary']
shutil.copytree(raw/'inventory',raw/'tampered-inventory',dirs_exist_ok=True)
metadata=next((raw/'tampered-inventory').glob('packaging-*.dist-info/METADATA'))
original=metadata.read_bytes();changed=original.replace(b'Version: 26.3',b'Version: 0.0')
assert original!=changed
metadata.write_bytes(changed)
(raw/'tamper.json').write_text(json.dumps({'path':str(metadata),'original_sha256':hashlib.sha256(original).hexdigest(),'tampered_sha256':hashlib.sha256(changed).hexdigest(),'operation':'Controlled edit of only packaging Version metadata from26.3to0.0'},indent=2)+'\n')
phase='mismatching'
os.environ['SECURESPHERE_SBOM_SITE_PACKAGES']='/raw/tampered-inventory'
mismatch=verifier.verify_dependency_sbom(Path('/input/requirements.txt'),pipeline_run_id='phase2-runtime-metadata-mismatch')
(raw/'mismatching-evidence.json').write_text(json.dumps(mismatch,indent=2)+'\n')
assert mismatch['status']=='fail' and mismatch['findings_count']==1,mismatch['summary']
print(json.dumps({'matching_status':matched['status'],'matching_findings':matched['findings_count'],'library_components':matched['details']['validation']['library_components'],'mismatching_status':mismatch['status'],'mismatching_findings':mismatch['findings_count'],'mismatched_packages':mismatch['details']['validation']['installed_inventory']['installed_version_mismatches']}))
