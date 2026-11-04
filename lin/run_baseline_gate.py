from pathlib import Path
import subprocess,sys,json,time
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts/model'))
from run_model import REQUIRED
records=[]
for driver in REQUIRED:
 start=time.time()
 command=[sys.executable,str(ROOT/'scripts/model/run_model.py'),str(ROOT/'results/builds/c72'),driver,'1']
 with (ROOT/'evidence'/('baseline_'+driver+'.console.log')).open('w') as log:
  result=subprocess.run(command,cwd=str(ROOT),stdout=log,stderr=subprocess.STDOUT)
 records.append(dict(driver=driver,command=command,exit_code=result.returncode,elapsed_seconds=time.time()-start))
 (ROOT/'evidence/baseline_gate.json').write_text(json.dumps(dict(hardware=False,source='c72',complete=len(records)==len(REQUIRED),drivers=records),indent=2)+'\n')
 print(driver,result.returncode,round(time.time()-start,1),flush=True)
