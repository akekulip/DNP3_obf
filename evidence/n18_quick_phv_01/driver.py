from pathlib import Path
import json,subprocess,time,hashlib,os,signal,datetime
j=Path(__file__).resolve().parent
compiler=Path('/home/philip/bf-sde-9.13.2/install/bin/bf-p4c')
cmd=[str(compiler),'--target','tofino','--arch','tna','-g','--quick-phv-alloc','-Xp4c=--enable-event-logger','-o',str(j/'out'),str(j/'source.p4')]
record=dict(schema='lin-compiler-diagnostic-v1',command=cmd,source_sha256=hashlib.sha256((j/'source.p4').read_bytes()).hexdigest(),compiler_sha256=hashlib.sha256(compiler.read_bytes()).hexdigest(),compiler=subprocess.check_output([str(compiler),'--version'],universal_newlines=True).strip(),created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),hardware=False,source_changed=False,standard_build_qualification=False,timeout_seconds=240)
t=time.monotonic()
with (j/'compile.log').open('x') as f:
 p=subprocess.Popen(cmd,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
 try:record['exit_code']=p.wait(timeout=240)
 except subprocess.TimeoutExpired:
  os.killpg(p.pid,signal.SIGTERM)
  try:p.wait(timeout=1)
  except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
  record.update(exit_code=124,timed_out=True)
record['elapsed_seconds']=time.monotonic()-t
record['compile_log_sha256']=hashlib.sha256((j/'compile.log').read_bytes()).hexdigest()
record['artifacts_sha256']={str(p.relative_to(j)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (j/'out').rglob('*') if p.is_file() and p.name in ('context.json','bfrt.json','tofino.bin','manifest.json')}
(j/'diagnostic.json').write_text(json.dumps(record,indent=2)+'\n')
