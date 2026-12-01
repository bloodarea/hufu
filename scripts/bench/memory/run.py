"""Reproducible Windows memory benchmark. Run from repo root:
python scripts/bench/memory/run.py load
python scripts/bench/memory/run.py idle
Load is component-level internal/proxy, not production tunnel dispatch.
All payloads/clients/fixture live outside the measured Go server process.
RSS means Windows WorkingSetSize; private_bytes is separate commit usage.
"""
import argparse, base64, concurrent.futures, ctypes as C, ctypes.wintypes as W
import hashlib, http.client, http.server, json, os, pathlib, secrets, shutil
import signal, socket, statistics, subprocess, tarfile, threading, time, urllib.parse, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[3]
OUT = ROOT / 'docs/internal/m4-02-evidence'
OUT.mkdir(parents=True, exist_ok=True)
K = C.WinDLL('kernel32', use_last_error=True)
P = C.WinDLL('psapi', use_last_error=True)
class PMC(C.Structure):
    _fields_ = [('cb',W.DWORD),('PageFaultCount',W.DWORD)] + [(n,C.c_size_t) for n in ('PeakWorkingSetSize','WorkingSetSize','QuotaPeakPagedPoolUsage','QuotaPagedPoolUsage','QuotaPeakNonPagedPoolUsage','QuotaNonPagedPoolUsage','PagefileUsage','PeakPagefileUsage','PrivateUsage')]
class ENTRY(C.Structure):
    _fields_ = [('dwSize',W.DWORD),('cntUsage',W.DWORD),('th32ProcessID',W.DWORD),('th32DefaultHeapID',C.c_size_t),('th32ModuleID',W.DWORD),('cntThreads',W.DWORD),('th32ParentProcessID',W.DWORD),('pcPriClassBase',W.LONG),('dwFlags',W.DWORD),('szExeFile',W.WCHAR*260)]
K.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD]; K.OpenProcess.restype=W.HANDLE
K.CloseHandle.argtypes=[W.HANDLE]
K.CreateToolhelp32Snapshot.argtypes=[W.DWORD,W.DWORD]; K.CreateToolhelp32Snapshot.restype=W.HANDLE
K.Process32FirstW.argtypes=[W.HANDLE,C.POINTER(ENTRY)]
K.Process32NextW.argtypes=[W.HANDLE,C.POINTER(ENTRY)]
P.GetProcessMemoryInfo.argtypes=[W.HANDLE,C.POINTER(PMC),W.DWORD]
K.TerminateProcess.argtypes=[W.HANDLE,W.UINT]

def rss(pid):
    h=K.OpenProcess(0x1000|0x10,False,pid)
    if not h: return None
    try:
        m=PMC(); m.cb=C.sizeof(m)
        if not P.GetProcessMemoryInfo(h,C.byref(m),m.cb): return None
        return dict(pid=pid,rss=m.WorkingSetSize,private_bytes=m.PrivateUsage,peak_working_set=m.PeakWorkingSetSize)
    finally: K.CloseHandle(h)

def processes():
    h=K.CreateToolhelp32Snapshot(2,0)
    if h==C.c_void_p(-1).value: raise OSError('process snapshot failed')
    rows=[]
    try:
        e=ENTRY();e.dwSize=C.sizeof(e)
        more=K.Process32FirstW(h,C.byref(e))
        while more:
            rows.append(dict(pid=e.th32ProcessID,parent=e.th32ParentProcessID,name=e.szExeFile))
            more=K.Process32NextW(h,C.byref(e))
    finally: K.CloseHandle(h)
    return rows

def tree(pid):
    rows=processes(); owned={pid}
    while True:
        added={r['pid'] for r in rows if r['parent'] in owned}-owned
        if not added: break
        owned |= added
    result=[]
    for r in rows:
        if r['pid'] in owned:
            m=rss(r['pid'])
            if m: result.append(dict(**r,**{k:v for k,v in m.items() if k!='pid'}))
    return result

def emit(path,data): path.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
def stat(values):
    if not values: return None
    s=sorted(values)
    return dict(min=min(s),median=statistics.median(s),p95=s[min(len(s)-1,int(len(s)*.95))],max=max(s))
def cmd(args,env,log):
    p=subprocess.run(args,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    record=dict(command=subprocess.list2cmdline(args),exit_code=p.returncode,output=p.stdout.decode('utf-8',errors='replace'))
    emit(log,record)
    if p.returncode: raise RuntimeError(record)

def finish(proc,known,records):
    method='already exited'
    if proc.poll() is None:
        try:
            proc.send_signal(signal.CTRL_BREAK_EVENT);method='CTRL_BREAK_EVENT / Go os.Interrupt'
            proc.wait(timeout=15)
        except (OSError,subprocess.TimeoutExpired):
            proc.terminate();proc.wait(timeout=10);method='forced terminate after interrupt failure'
    deadline=time.monotonic()+10
    remaining=[]
    while time.monotonic()<deadline:
        alive={p['pid'] for p in processes()}
        remaining=[pid for pid in known if pid in alive]
        if not remaining: break
        time.sleep(.2)
    forced=[]
    for pid in remaining:
        h=K.OpenProcess(1,False,pid)
        if h:
            K.TerminateProcess(h,1);K.CloseHandle(h);forced.append(pid)
    records.append(dict(exit_code=proc.returncode,pid=proc.pid,method=method,child_pids_seen=sorted(known),forced_children=forced))

class Fixture(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args): pass
    def do_GET(self):
        q=urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if self.headers.get('Authorization')!='Bearer '+self.server.pat:
            with self.server.lock: self.server.auth_failures+=1
            self.send_error(403);return
        n=int(q['bytes'][0]);rid=q['round'][0]
        with self.server.lock:
            self.server.authorized+=1
            gate=self.server.gates.setdefault(rid,threading.Barrier(4))
        gate.wait(timeout=30)
        header=tarfile.TarInfo('payload.bin');header.size=n
        self.send_response(200);self.send_header('Content-Type','application/x-tar');self.send_header('Content-Length',str(n+1536));self.end_headers()
        self.wfile.write(header.tobuf(format=tarfile.USTAR_FORMAT))
        chunk=bytes(32768)
        left=n
        while left:
            part=chunk[:min(left,len(chunk))];self.wfile.write(part);left-=len(part);time.sleep(.002)
        self.wfile.write(bytes(1024));self.wfile.flush()

class Sampler:
    def __init__(self,pid,url,path):
        self.pid,self.url,self.path=pid,url,path;self.rows=[];self.phase='baseline';self.stop=threading.Event();self.thread=threading.Thread(target=self.loop,daemon=True)
    def loop(self):
        started=time.monotonic()
        with self.path.open('w',encoding='utf-8') as f:
            while not self.stop.is_set():
                row=dict(seconds=round(time.monotonic()-started,3),phase=self.phase,os=rss(self.pid))
                try:
                    with urllib.request.urlopen(self.url+'/stats',timeout=2) as response: row['go']=json.load(response)
                except Exception as ex: row['sample_error']=str(ex)
                self.rows.append(row);f.write(json.dumps(row)+'\n');f.flush();self.stop.wait(.25)
    def start(self): self.thread.start()
    def close(self): self.stop.set();self.thread.join(timeout=5)

def load(temp,env):
    exe=temp/'proxy-memory.exe';cmd(['go','build','-tags','nogui','-o',str(exe),'./scripts/bench/memory'],env,OUT/'build-component.json')
    pat=secrets.token_urlsafe(32);env=env.copy();env['BENCH_PAT']=pat
    fixture=http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture)
    fixture.pat=pat;fixture.authorized=fixture.auth_failures=0;fixture.lock=threading.Lock();fixture.gates={}
    threading.Thread(target=fixture.serve_forever,daemon=True).start()
    stdout=(OUT/'component-stdout.log').open('w',encoding='utf-8');stderr=(OUT/'component-stderr.log').open('w',encoding='utf-8')
    proc=subprocess.Popen([str(exe),'-upstream',f'http://127.0.0.1:{fixture.server_port}'],cwd=ROOT,env=env,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    sampler=None;cleanup=[];results=[]
    try:
        ready=OUT/'component-stdout.log';deadline=time.monotonic()+30
        while not ready.stat().st_size and proc.poll() is None and time.monotonic()<deadline: time.sleep(.1)
        info=json.loads(ready.read_text(encoding='utf-8').splitlines()[0]);url=info['url']
        def snapshot():
            with urllib.request.urlopen(url+'/stats?full=1',timeout=5) as r: return json.load(r)
        sampler=Sampler(proc.pid,url,OUT/'component-samples.jsonl');sampler.start();time.sleep(8)
        snapshots=dict(before=snapshot())
        for index,mib in enumerate([32,200,400,200]):
            n=mib*1024*1024;phase=f'load-{index}-{mib}MiB';start=time.monotonic();sampler.phase=phase
            header=tarfile.TarInfo('payload.bin');header.size=n;expected=hashlib.sha256();expected.update(header.tobuf(format=tarfile.USTAR_FORMAT))
            for _ in range(n//32768): expected.update(bytes(32768))
            expected.update(bytes(1024));digest=expected.hexdigest()
            def client(number):
                c=http.client.HTTPConnection('127.0.0.1',int(url.rsplit(':',1)[1]),timeout=90)
                try:
                    c.request('GET',f'/payload.tar?bytes={n}&round={index}');r=c.getresponse();assert r.status==200
                    h=hashlib.sha256();count=0
                    while True:
                        block=r.read(32768)
                        if not block: break
                        count+=len(block);h.update(block)
                    assert count==n+1536 and h.hexdigest()==digest
                    return dict(client=number,bytes=count,sha256=h.hexdigest(),status=r.status)
                finally: c.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool: receipts=list(pool.map(client,range(4)))
            results.append(dict(phase=phase,payload_mib_per_stream=mib,concurrency=4,duration_seconds=time.monotonic()-start,clients=receipts))
            snapshots[phase+'-end']=snapshot();sampler.phase=f'natural-recovery-{index}';time.sleep(5)
            snapshots[phase+'-natural']=snapshot()
            sampler.phase=f'post-gc-{index}'
            req=urllib.request.Request(url+'/gc',method='POST')
            with urllib.request.urlopen(req,timeout=5) as r: assert r.status==204
            time.sleep(3);snapshots[phase+'-post-gc']=snapshot()
            emit(OUT/'component-rounds.json',results);emit(OUT/'component-memstats.json',snapshots)
            print(json.dumps(dict(finished=phase,bytes=sum(c['bytes'] for c in receipts))),flush=True)
        sampler.close();sampler=None
        rows=[json.loads(line) for line in (OUT/'component-samples.jsonl').read_text().splitlines()]
        baseline=[r for r in rows if r['phase']=='baseline' and r['seconds']>=3]
        base_rss=statistics.median(r['os']['rss'] for r in baseline);base_heap=statistics.median(r['go']['heap_alloc'] for r in baseline)
        summary=dict(scope='component-level: real internal/proxy, server-held synthetic PAT; not production runtime dispatch',baseline_rss=base_rss,baseline_heap_alloc=base_heap,fixture_authorized=fixture.authorized,fixture_auth_failures=fixture.auth_failures,rounds=[])
        for result in results:
            rr=[r for r in rows if r['phase']==result['phase']]
            peak=max(r['os']['rss'] for r in rr);hp=max(r['go']['heap_alloc'] for r in rr)
            summary['rounds'].append(dict(**result,rss=stat([r['os']['rss'] for r in rr]),heap_alloc=stat([r['go']['heap_alloc'] for r in rr]),rss_peak_delta=peak-base_rss,heap_peak_delta=hp-base_heap,max_active=max(r['go']['active'] for r in rr),samples=len(rr)))
        summary['rss_delta_under_32MB']=all(x['rss_peak_delta']<32000000 for x in summary['rounds'])
        summary['finite_run_note']='Finite runs support no observed retention, not a universal proof of no leak.'
        emit(OUT/'component-summary.json',summary)
    finally:
        if sampler: sampler.close()
        finish(proc,set(),cleanup);fixture.shutdown();fixture.server_close();stdout.close();stderr.close();emit(OUT/'component-cleanup.json',cleanup)

def idle(temp,env):
    output={};cleanup=[]
    for mode in ['nogui','desktop']:
        exe=temp/(mode+'.exe');args=['go','build']
        if mode=='nogui':args+=['-tags','nogui']
        cmd(args+['-o',str(exe),'./cmd/hufud'],env,OUT/('build-'+mode+'.json'))
        root=temp/mode;root.mkdir();localenv=env.copy();localenv.update(HUFU_DATA_DIR=str(root/'data'),HUFU_KEK=base64.b64encode(secrets.token_bytes(32)).decode(),HUFU_IDENTITY_FILE=str(root/'srv.identity'),HUFU_IDENTITY_PASSPHRASE=secrets.token_urlsafe(24),LOCALAPPDATA=str(root/'localappdata'))
        for key in ['HUFU_KEK_FILE','HUFU_DATABASE_PATH','HUFU_DESKTOP_WEBVIEW2_MISSING']:localenv.pop(key,None)
        args=[str(exe),'serve','--admin-listen','127.0.0.1:0','--tunnel-listen','127.0.0.1:0']
        if mode=='nogui':args+=['--web']
        with (OUT/(mode+'-stdout.log')).open('w',encoding='utf-8') as log:
            proc=subprocess.Popen(args,cwd=ROOT,env=localenv,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
            rows=[];known=set();start=time.monotonic()
            try:
                with (OUT/(mode+'-samples.jsonl')).open('w',encoding='utf-8') as samples:
                    while time.monotonic()-start<60 and proc.poll() is None:
                        ps=tree(proc.pid);known.update(p['pid'] for p in ps if p['pid']!=proc.pid)
                        row=dict(seconds=round(time.monotonic()-start,3),processes=ps)
                        row['main_rss']=sum(p['rss'] for p in ps if p['pid']==proc.pid)
                        row['webview_rss']=sum(p['rss'] for p in ps if p['name'].lower()=='msedgewebview2.exe')
                        row['tree_rss']=sum(p['rss'] for p in ps)
                        row['main_private_bytes']=sum(p['private_bytes'] for p in ps if p['pid']==proc.pid)
                        rows.append(row);samples.write(json.dumps(row)+'\n');samples.flush();time.sleep(.5)
                steady=[r for r in rows if r['seconds']>=45]
                output[mode]=dict(command=subprocess.list2cmdline(args),pid=proc.pid,samples=len(rows),steady_window_seconds=[45,60],steady_main_rss=stat([r['main_rss'] for r in steady]),steady_webview_rss=stat([r['webview_rss'] for r in steady]),steady_tree_rss=stat([r['tree_rss'] for r in steady]),steady_main_private_bytes=stat([r['main_private_bytes'] for r in steady]),max_webview_count=max([sum(p['name'].lower()=='msedgewebview2.exe' for p in r['processes']) for r in rows],default=0),startup_peak_main_rss=max([r['main_rss'] for r in rows],default=0),observed_seconds=rows[-1]['seconds'] if rows else 0)
                emit(OUT/'idle-summary.json',output)
                print(json.dumps(dict(idle_completed=mode,summary=output[mode])),flush=True)
            finally: finish(proc,known,cleanup);emit(OUT/'idle-cleanup.json',cleanup)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('mode',choices=['load','idle']);opt=parser.parse_args()
    temp=ROOT/('docs/internal/.m4-02-'+opt.mode+'-tmp');temp.mkdir(exist_ok=False)
    env=os.environ.copy();env.update(TMP=str(temp),TEMP=str(temp),GOTMPDIR=str(temp))
    try:
        if opt.mode=='load': load(temp,env)
        else: idle(temp,env)
    finally:
        assert temp.resolve().parent==(ROOT/'docs/internal').resolve() and temp.name=='.m4-02-'+opt.mode+'-tmp'
        shutil.rmtree(temp)
        emit(OUT/(opt.mode+'-temp-cleanup.json'),dict(path=str(temp),removed=not temp.exists()))
if __name__=='__main__': main()
