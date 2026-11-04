from pathlib import Path
import os,subprocess,json,time,signal,datetime,hashlib
r=Path('/home/philip/Projects/DNP3-lin-offline');j=Path(__file__).resolve().parent
net=os.readlink('/proc/self/ns/net');user=os.readlink('/proc/self/ns/user')
assert hashlib.sha256((r/'lin/linux_window_probe.py').read_bytes()).hexdigest()=='c5cea7a227c4f4959c239f4d1127f3d202850fa34b0c810d64b0744935601d5c'
rows=[]
for image in ('native','prepared'):
 out=r/'evidence'/('linux_window_'+image+'_small_initial_01');assert not out.exists()
 cmd=['unshare','-Urn','--','python3','-B','lin/linux_window_probe.py','--parent-netns',net,'--parent-userns',user,'--small-initial-client-buffer','--image',image,'--case','constrained-window','--output',str(out)]
 start=time.monotonic();row=dict(command=cmd,created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),hardware=False,model_execution=False)
 with (j/(image+'.log')).open('x') as f:
  p=subprocess.Popen(cmd,cwd=str(r),stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
  try:row['exit_code']=p.wait(timeout=60)
  except subprocess.TimeoutExpired:
   os.killpg(p.pid,signal.SIGTERM)
   try:p.wait(timeout=1)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
   row.update(exit_code=124,timed_out=True)
 row['elapsed_seconds']=time.monotonic()-start;rows.append(row)
 (j/'commands.json').write_text(json.dumps(rows,indent=2)+'\n')
