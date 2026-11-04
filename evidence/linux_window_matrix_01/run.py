import pathlib,subprocess,time,json,hashlib,os
r=pathlib.Path(__file__).resolve().parents[2];o=pathlib.Path(__file__).parent;spec=json.loads((o/'launcher.json').read_text());results=[]
for image in ['native','prepared']:
 for case in ['constrained-window','zero-window']:
  name='linux_window_'+image+'_'+case.replace('-','_')+'_01';out=r/'evidence'/name;assert not out.exists();cmd=['unshare','-Urn','--pid','--fork','--kill-child','--mount-proc','python3','-B','lin/linux_window_probe.py','--parent-netns',spec['original']['netns'],'--parent-userns',spec['original']['userns'],'--output',str(out),'--image',image,'--case',case];start=time.monotonic()
  try:
   q=subprocess.run(cmd,cwd=str(r),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30);data=q.stdout;code=q.returncode;timed_out=False
  except subprocess.TimeoutExpired as e:data=e.stdout or b'';code=None;timed_out=True
  log=o/(name+'.log');log.write_bytes(data);results.append(dict(command=cmd,exit_code=code,timed_out=timed_out,elapsed_seconds=time.monotonic()-start,output=str(out),log_sha256=hashlib.sha256(data).hexdigest(),hardware=False,p4_executed=False));(o/'results.json').write_text(json.dumps(results,indent=2)+'\n');print(name,code,flush=True)
