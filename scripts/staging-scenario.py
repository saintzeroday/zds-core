#!/usr/bin/env python3
"""Finite staging acceptance journey; run inside an isolated loopback namespace."""
import argparse, base64, hashlib, hmac, importlib.util, json, os
from pathlib import Path
import signal, subprocess, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone
sys.dont_write_bytecode = True

def main():
    p=argparse.ArgumentParser()
    for n in ('binary','workspace','graph','catalog','tasks','locks','evidence','network-fixture'):
        p.add_argument('--'+n, required=True, type=Path)
    p.add_argument('--owner-task', required=True)
    p.add_argument('--nmap-fixture', type=Path)
    a=p.parse_args()
    for n in ('binary','workspace','graph','catalog','tasks','locks','evidence','network_fixture'):setattr(a,n,getattr(a,n).resolve())
    checks=[];process=None;logs=[];completed=False
    def check(name,valid):
        checks.append({'name':name,'passed':bool(valid)})
        if not valid: raise RuntimeError('acceptance failed: '+name)
    interfaces=json.loads(subprocess.check_output(['ip','-j','address']))
    check('isolated loopback only',len(interfaces)==1 and interfaces[0]['ifname']=='lo')
    proc_status=Path('/proc/self/status').read_text()
    isolation={k:v.strip() for line in proc_status.splitlines() if ':' in line for k,v in [line.split(':',1)] if k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb','NoNewPrivs')}
    check('capabilities dropped',all(int(v,16)==0 for k,v in isolation.items() if k.startswith('Cap')) and isolation.get('NoNewPrivs')=='1')
    def cli(*args,expected=0):
        r=subprocess.run([str(a.binary),'staging',*args],capture_output=True,timeout=35)
        if r.returncode!=expected: raise RuntimeError('staging CLI failed: '+args[0]+' '+r.stderr.decode()[:300])
        return r
    spec=importlib.util.spec_from_file_location('existing_graph',a.graph);g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
    cat=json.loads(a.catalog.read_text());decision=g.admission(cat,'ZDS Core','INTEGRATE_EXISTING');owners,provenance=g.admission_ownership(decision,a.tasks,a.locks)
    owners=[o for o in owners if o['task']!=a.owner_task]
    record={'disposition':'ALLOW' if decision['disposition']=='ALLOW' and not owners else 'DENY','capability':'ZDS Core','decision':decision,'owners':owners,'owner_task':a.owner_task,'state_provenance':provenance,'observed_at':datetime.now(timezone.utc).isoformat(),'graph_sha256':hashlib.sha256(a.graph.read_bytes()).hexdigest(),'catalog_sha256':hashlib.sha256(a.catalog.read_bytes()).hexdigest()}
    raw=(json.dumps(record,indent=2)+'\n').encode()
    with a.evidence.open('xb') as f:f.write(raw)
    if record['disposition']!='ALLOW': print('Graph denied staging initialization',file=sys.stderr);return 2
    check('graph duplicate creation denied',g.admission(cat,'ZDS Core','NEW_CAPABILITY_ALLOWED')['disposition']!='ALLOW')
    a.workspace.mkdir(mode=0o700,exist_ok=True)
    check('empty private workspace',not any(a.workspace.iterdir()) and a.workspace.stat().st_mode&0o077==0)
    cli('init','--dir',str(a.workspace),'--graph-admission',str(a.evidence.resolve()),'--graph-sha256',hashlib.sha256(raw).hexdigest())
    config=a.workspace/'staging.json'
    cfg=json.loads(config.read_text());url='http://'+cfg['listen'];opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def token(i):return (a.workspace/f'principal-{i}.jwt').read_text()
    def request(path,principal=1,body=None,token_override=None,headers=None):
        hdr={'Authorization':'Bearer '+(token_override if token_override is not None else token(principal))} if principal else {}
        hdr.update(headers or {})
        if body is not None and not isinstance(body,bytes):body=json.dumps(body).encode()
        req=urllib.request.Request(url+path,data=body,headers=hdr,method='POST' if body is not None else 'GET')
        try:
            with opener.open(req,timeout=25) as response: code=response.status;data=response.read(4<<20)
        except urllib.error.HTTPError as e:code=e.code;data=e.read(4<<20)
        try: return code,json.loads(data)
        except ValueError:return code,{}
    def start(expect_ready=True):
        nonlocal process
        log=(a.workspace/f'server-{len(logs)}.jsonl').open('wb');logs.append(log)
        process=subprocess.Popen([str(a.binary),'staging','serve','--config',str(config)],stdout=log,stderr=log)
        for _ in range(120):
            if process.poll() is not None:raise RuntimeError('server exited: '+(a.workspace/f'server-{len(logs)-1}.jsonl').read_text()[-600:])
            try:
                if request('/readyz' if expect_ready else '/livez',0)[0]==200:return
            except OSError:pass
            time.sleep(.05)
        raise RuntimeError('readiness deadline')
    def stop(crash=False):
        nonlocal process
        if process is None:return
        process.send_signal(signal.SIGKILL if crash else signal.SIGTERM);rc=process.wait(timeout=30);process=None
        check('unclean interruption' if crash else 'clean shutdown',rc==(-signal.SIGKILL if crash else 0))
    def control(kind,id,disabled):
        return request('/api/v1/staging/control',1,{'kind':kind,'id':str(id),'disabled':disabled})[0]
    def altered(claim,value):
        parts=token(1).split('.');payload=json.loads(base64.urlsafe_b64decode(parts[1]+'=='));payload[claim]=value
        enc=lambda b:base64.urlsafe_b64encode(b).rstrip(b'=').decode()
        signed=parts[0]+'.'+enc(json.dumps(payload,separators=(',',':')).encode())
        return signed+'.'+enc(hmac.new((a.workspace/'issuer.key').read_bytes(),signed.encode(),hashlib.sha256).digest())
    try:
        cli('check','--config',str(config));check('config valid',True);start();check('startup health',request('/livez',0)[0]==200)
        check('anonymous denied',request('/api/v1/staging/status',0)[0]==401)
        check('legacy route denied',request('/api/v1/agents/register',1,{})[0]==404)
        check('api key fallback denied',request('/api/v1/staging/status',0,headers={'X-API-Key':'fake'})[0]==401)
        for field,value in [('tenant_id',2),('environment','production'),('exp',int(time.time())-1),('role','viewer')]:
            check('identity '+field+' denied',request('/api/v1/staging/status',1,token_override=altered(field,value))[0]==401)
        check('bad signature denied',request('/api/v1/staging/status',1,token_override=token(1)[:-4]+'AAAA')[0]==401)
        check('wrong tenant header',request('/api/v1/staging/status',1,headers={'X-Tenant-ID':'2'})[0]==403)
        check('agent cannot administer',request('/api/v1/staging/status',3)[0]==401)
        check('human cannot collect as service',request('/api/v1/staging/collect',1,{})[0]==401)
        check('principal disable persists',control('principal',2,True)==200 and request('/api/v1/staging/collect',2,{})[0]==401)
        check('principal enable',control('principal',2,False)==200)
        check('connector disable',control('connector','local-config',True)==200 and request('/api/v1/staging/collect',2,{})[0]==403)
        check('connector enable',control('connector','local-config',False)==200)
        check('environment disable',control('environment','staging-local',True)==200 and request('/readyz',0)[0]==503 and request('/api/v1/staging/collect',2,{})[0]==403)
        check('environment enable',control('environment','staging-local',False)==200)
        control('breaker','local-config',False)
        code,base=request('/api/v1/staging/collect',2,{})
        check('baseline persisted',code==200 and base['findings']==0)
        nmap=b'<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>'
        if a.nmap_fixture: nmap=a.nmap_fixture.resolve().read_bytes()
        check('nmap import',request('/api/v1/staging/import/staging-nmap',2,nmap)[0]==200)
        asset_ids=sorted(x['asset_id'] for x in request('/api/v1/assets')[1])
        finding_ids=sorted(x['id'] for x in request('/api/v1/findings')[1])
        check('nmap repeat accepted',request('/api/v1/staging/import/staging-nmap',2,nmap)[0]==200)
        check('nmap stored identities idempotent',asset_ids==sorted(x['asset_id'] for x in request('/api/v1/assets')[1]) and finding_ids==sorted(x['id'] for x in request('/api/v1/findings')[1]))
        report=a.network_fixture.read_bytes()
        check('network assurance import',request('/api/v1/staging/import/staging-network-assurance',2,report)[0]==200)
        check('outside scope rejected',request('/api/v1/staging/import/staging-nmap',2,nmap.replace(b'192.0.2.10',b'203.0.113.8'))[0]==400)
        check('secret denied',request('/api/v1/staging/import/staging-nmap',2,b'password=STAGING_SECRET_MUST_NOT_PERSIST_123')[0]==403)
        check('encoded privacy bypass denied',request('/api/v1/staging/import/staging-nmap',2,nmap.replace(b'https',b'person&#64;example.test'))[0]==403)
        check('breaker open',request('/api/v1/staging/import/staging-nmap',2,nmap)[0]==403)
        check('breaker reset',control('breaker','staging-nmap',False)==200)
        stop(True);start();check('restart retains baseline',request('/api/v1/staging/status')[1]['last']['local-config-http-v1']==base['artifact'])
        check('continued collection',request('/api/v1/staging/collect',2,{})[0]==200)
        stop();(a.workspace/'target.json').write_bytes(b'{"secure":false}');start()
        code,changed=request('/api/v1/staging/collect',2,{})
        check('later drift finding',code==200 and changed['findings']==1)
        code,proposal=request('/api/v1/staging/propose',3,{})
        check('agent proposes',code==200);wid=proposal['workflow_id']
        check('sensitive workflow event rejected',request(f'/api/v1/workflows/{wid}/execute',1,{'event':'password=STAGING_SECRET_MUST_NOT_PERSIST_123'})[0]==400)
        code,result=request(f'/api/v1/workflows/{wid}/execute',1,{})
        check('unapproved execution denied',code==200 and result.get('Status')=='failed')
        stop();start();check('proposal restored',request('/api/v1/staging/status')[1]['workflow_id']==wid)
        check('human approval',request('/api/v1/staging/approve',1,{})[0]==200)
        code,result=request(f'/api/v1/workflows/{wid}/execute',1,{})
        check('verified remediation',code==200 and result.get('Status')=='completed')
        code,result=request(f'/api/v1/workflows/{wid}/execute',1,{})
        check('replay denied',code==200 and result.get('Status')=='failed')
        code,final=request('/api/v1/staging/collect',2,{})
        check('final assessment',code==200 and final['findings']==0)
        # Revocation is durable and cannot be replaced by a legacy credential.
        claims=json.loads(base64.urlsafe_b64decode(token(3).split('.')[1]+'=='))
        check('assertion revoked',control('revoke',claims['jti'],True)==200 and request('/api/v1/staging/propose',3,{})[0]==401)
        stop();start(False);check('revocation after restart',request('/api/v1/staging/propose',3,{})[0]==401);stop()
        cli('export','--config',str(config));cli('verify','--artifact',str(a.workspace/'export.json'),'--pins',str(a.workspace/'trusted-pins.json'));check('offline receipt verification',True)
        original=(a.workspace/'export.json').read_bytes();altered_out=json.loads(original);altered_out['observations'][0]['data_sha256']='0'*64
        tamper=a.workspace/'tampered.json';tamper.write_text(json.dumps(altered_out));r=subprocess.run([str(a.binary),'staging','verify','--artifact',str(tamper),'--pins',str(a.workspace/'trusted-pins.json')],capture_output=True)
        check('tampered evidence rejected',r.returncode!=0)
        check('secret leakage scan',all(b'STAGING_SECRET_MUST_NOT_PERSIST_123' not in p.read_bytes() for p in a.workspace.rglob('*') if p.is_file()))
        credentials=[(a.workspace/'issuer.key').read_bytes(),*[token(i).encode() for i in range(1,5)]]
        check('credential leakage scan',all(not any(secret in p.read_bytes() for secret in credentials) for p in a.workspace.rglob('*') if p.is_file() and p.name not in ['issuer.key',*[f'principal-{i}.jwt' for i in range(1,5)]]))
        check('target independently restored',(a.workspace/'target.json').read_bytes()==b'{"secure":true}')
        # Copy only portable artifacts and verify independently of DB/ledger.
        offline=a.workspace/'offline';offline.mkdir();(offline/'export.json').write_bytes(original);(offline/'pins.json').write_bytes((a.workspace/'trusted-pins.json').read_bytes());cli('verify','--artifact',str(offline/'export.json'),'--pins',str(offline/'pins.json'));check('export alone verifies',True)
        completed=True
    finally:
        if process is not None:process.terminate();process.wait(timeout=30)
        for log in logs:log.close()
        result={'uid':os.getuid(),'isolation':isolation,'completed':completed,'checks':checks,'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks),'production_deployed':False,'environment':'isolated disposable staging-local'}
        (a.workspace/'acceptance.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result));return 0
if __name__=='__main__':raise SystemExit(main())
