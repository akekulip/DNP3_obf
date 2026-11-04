from pathlib import Path
import subprocess,time,json,hashlib,os,signal,sys
out=Path(__file__).resolve().parent
compiler=Path('/home/philip/bf-sde-9.13.2/install/bin/bf-p4c')
source=out/'response_only_split_n_functional.p4'
cmd=[str(compiler),'--target','tofino','--arch','tna','-g','--quick-phv-alloc','-Xp4c=--enable-event-logger','-Xp4c=-Tlower_parser:5','-o',str(out/'out'),str(source)]
sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
record=dict(command=cmd,source_sha256=sha(source),compiler_sha256=sha(compiler),runner_sha256=sha(__file__),diagnostic_only=True,qualification=False,hardware=False,timeout_seconds=180)
start=time.monotonic()
with (out/'compile.log').open('xb') as f:
 p=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
 try:record['exit_code']=p.wait(timeout=180)
 except subprocess.TimeoutExpired:
  os.killpg(p.pid,signal.SIGTERM)
  try:p.wait(timeout=5)
  except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
  record['exit_code']=124
record.update(elapsed_seconds=time.monotonic()-start,compile_log_sha256=sha(out/'compile.log'))
(out/'report.json').write_text(json.dumps(record,indent=2)+chr(10))
print(json.dumps(record,indent=2))
