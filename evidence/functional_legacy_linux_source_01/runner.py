from pathlib import Path
import os,sys,json,time,hashlib,subprocess
root=Path.cwd();out=root/'evidence/functional_legacy_linux_source_01'
files=['scripts/model/model_profile.py','scripts/hardware/sealed_profile.py','scripts/model/model_response_ready.py','scripts/model/model_summary.py','scripts/model/telemetry_from_log.py','lin/package_functional.py']
def hashes():return {f:hashlib.sha256((root/f).read_bytes()).hexdigest() for f in files}
commands=[[sys.executable,'-m','unittest','lin.test_functional_legacy_gate','lin.test_package_functional','-v'],[sys.executable,'-m','pytest','-q','tests/model/test_current_closure.py','tests/model/test_model_summary_coverage.py','tests/model/test_response_ready_stimulus.py','tests/model/test_rearm_response_ready.py','tests/model/test_abort_response_ready.py','tests/model/test_fin_busy_observation.py','tests/model/test_record_closure.py']]
results=[]
for i,cmd in enumerate(commands):
 before=hashes();start=time.monotonic();log=out/('check_%02d.log'%i)
 with log.open('wb') as f:r=subprocess.run(cmd,env=dict(os.environ,PYTHONPATH=os.pathsep.join([str(root),str(root/'lin')])),stdout=f,stderr=subprocess.STDOUT)
 results.append(dict(command=cmd,python=sys.version,exit_code=r.returncode,elapsed_seconds=time.monotonic()-start,before=before,after=hashes(),log_sha256=hashlib.sha256(log.read_bytes()).hexdigest()))
 (out/'report.json').write_text(json.dumps(results,indent=2)+'\n')
 print(i,r.returncode,flush=True)
