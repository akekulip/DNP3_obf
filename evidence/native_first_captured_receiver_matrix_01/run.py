import pathlib,json,subprocess,time,hashlib,datetime
r=pathlib.Path('/home/philip/Projects/DNP3-lin-offline');o=r/'evidence/native_first_captured_receiver_matrix_01';rows=[]
for point,number in [(0,19),(1,20)]:
 report=r/('results/models/lin_read_padding_functional_%s_01/read_padding_diagnostic.json'%number);build=r/('results/builds/lin_read_padding_functional_%s'%number)
 common=['--capture-report',str(report),'--capture-build',str(build),'--capture-pair','receiver0-pad1']
 pre=['python3','-B','lin/software_receiver_gate.py','capture-preflight']+common
 run=['python3','-B','lin/software_receiver_gate.py','run','--binary',str(r/'results/builds/lin_receiver_source0_01/full_read_gate'),'--endpoint-configuration',str(r/'results/builds/lin_receiver_source0_01/configuration_manifest.json'),'--output',str(r/('evidence/native_first_captured_receiver_point%s_01'%point)),'--reads','1']+common
 for label,cmd in [('preflight',pre),('receiver',run)]:
  log=o/('point%s_%s.log'%(point,label));start=time.monotonic()
  with log.open('x') as f:p=subprocess.run(cmd,cwd=str(r),stdout=f,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,timeout=60)
  rows.append({'point':point,'gate':label,'command':cmd,'exit_code':p.returncode,'elapsed_seconds':time.monotonic()-start,'log_sha256':hashlib.sha256(log.read_bytes()).hexdigest(),'hardware':False})
  (o/'results.json').write_text(json.dumps(rows,indent=2)+chr(10))
  if p.returncode:raise SystemExit(p.returncode)
