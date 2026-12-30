#!/usr/bin/env python3
# Run from the repo root after "sh scripts/build.sh linux amd64", or set
# HUFU_CLI_TEST_SERVER and HUFU_CLI_TEST_CLIENT to freshly built binaries.
# Use only loopback, a temporary test identity, and a local administrator
# approval. Never print the approval code or any passphrase.
from pathlib import Path
import json, os, re, secrets, socket, stat, subprocess, tempfile, time

server_bin = str(Path(os.environ.get('HUFU_CLI_TEST_SERVER', 'dist/web/hufud')).resolve())
client_bin = str(Path(os.environ.get('HUFU_CLI_TEST_CLIENT', 'dist/web/hufu')).resolve())
env = {k:v for k,v in os.environ.items() if not k.startswith('HUFU_')}
print(subprocess.check_output([client_bin, '--version'], text=True).strip(), 'Linux', os.uname().machine)
def run(bin,args,env):
    return subprocess.run([bin,*args],env=env,capture_output=True,text=True,timeout=12)
with tempfile.TemporaryDirectory(prefix='hufu-enrollment-') as tmp:
    root = Path(tmp)
    server_dir = root/'server'
    server_dir.mkdir(mode=0o700)
    env['DBUS_SESSION_BUS_ADDRESS'] = 'unix:path='+str(root/'missing-dbus')
    server_env = dict(env, HUFU_IDENTITY_FILE=str(server_dir/'server.identity'), HUFU_IDENTITY_PASSPHRASE=secrets.token_urlsafe(48))
    ports=[]
    with socket.socket() as a, socket.socket() as b:
        for x in (a,b):
            x.bind(('127.0.0.1',0))
            ports.append(x.getsockname()[1])
    for k,v in [('HOME',str(root)),('XDG_CONFIG_HOME',str(root/'config'))]:
        env[k]=v;server_env[k]=v
    addr=f'127.0.0.1:{ports[1]}'
    log_path=root/'server.log'
    with log_path.open('w') as log:
        proc=subprocess.Popen([server_bin,'serve','--web','--data-dir',str(server_dir),'--admin-listen',f'127.0.0.1:{ports[0]}','--tunnel-listen',addr],env=server_env,stdout=log,stderr=log)
        try:
            for retry in range(90):
                pin=re.search(r'tunnel_spki=(sha256:[0-9a-f]{64})',log_path.read_text())
                if pin: break
                assert proc.poll() is None, 'server stopped during startup'
                time.sleep(.10)
            assert pin, 'server did not start'
            opts=['--data-dir',str(root/'client')]
            trust=run(client_bin,[*opts,'trust','add','--server',addr,'--pin',pin[1],'--json'],env)
            assert trust.returncode==0 and json.loads(trust.stdout)['trusted']
            print('PASS trust add (locally verified tunnel SPKI)')
            bind_args=[*opts,'--server',addr,'bind','--json']
            unconfigured=run(client_bin,bind_args,env)
            assert unconfigured.returncode != 0 and '已拒绝静默降级' in unconfigured.stderr
            assert all(f.parent == root/'client'/'trust' for f in (root/'client').rglob('*') if f.is_file()), 'unexpected persisted artifact'
            print('PASS no keyring and no flags: bind fails before creating device identity')
            key=root/'device.identity'
            passfile=root/'owner.pass'
            fd=os.open(passfile,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f: f.write(secrets.token_urlsafe(48)+'\n')
            flags=['--identity-file',str(key),'--identity-passphrase-file',str(passfile)]
            bind=run(client_bin,[*flags,*bind_args],env)
            assert bind.returncode==0, bind.stderr
            pending=json.loads(bind.stdout)
            assert pending['status']=='pending' and re.fullmatch('[0-9]{8}',pending['code'])
            assert key.read_bytes().startswith(b'HUFUKEY\1') and stat.S_IMODE(key.stat().st_mode)==0o600
            print('PASS explicit encrypted identity: bind pending, file mode 0600')
            status_args=[*flags,*opts,'--server',addr,'status','--connect','--json']
            before=run(client_bin,status_args,env)
            assert before.returncode==0
            before=json.loads(before.stdout)
            assert before['connection']!='connected' and before['identity']=='present'
            print('PASS enrollment does not grant access before approval')
            import sqlite3
            approval=run(server_bin,['admin','device','approve',pending['code'],'--data-dir',str(server_dir)],server_env)
            assert approval.returncode==0, 'local approval failed'
            after=run(client_bin,status_args,env)
            assert after.returncode==0
            after=json.loads(after.stdout)
            assert after['connection']=='connected' and after['fingerprint']==before['fingerprint']
            with sqlite3.connect(server_dir/'hufu.db') as db:
                assert db.execute('select count(*) from policies').fetchone()[0]==0
            print('PASS local approval -> new process unlocks same identity -> mTLS status connected; no policy granted')
            old=key.read_bytes()
            passfile.chmod(0o644)
            unsafe=run(client_bin,status_args,env)
            assert unsafe.returncode!=0 and 'owner-only regular file' in unsafe.stderr
            passfile.chmod(0o600)
            print('PASS insecure passphrase-file permissions rejected')
            passfile.write_text(secrets.token_urlsafe(48)+'\n')
            bad=run(client_bin,[*flags,*bind_args],env)
            assert bad.returncode!=0 and 'cannot unlock device identity' in bad.stderr and key.read_bytes()==old
            print('PASS wrong passphrase rejected; encrypted file unchanged')
        finally:
            proc.terminate()
            proc.wait(timeout=8)
