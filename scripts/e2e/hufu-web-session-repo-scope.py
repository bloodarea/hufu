#!/usr/bin/env python3
"""Exercise real Chromium, CLI, hufud and an ephemeral TLS Git backend on loopback.

HUFU_WEB_BINARY and HUFU_WEB_CLIENT select freshly built binaries;
HUFU_CHROMIUM optionally selects a Chromium executable. Default test is fully
offline. Set HUFU_TEST_REAL_STEP_UP_EXPIRY=1 to wait out the real five-minute
server timer and check the next browser save step-up in the same session.
"""
import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SERVER = Path(os.environ.get('HUFU_WEB_BINARY', ROOT / 'dist/web/hufud')).resolve()
CLIENT = Path(os.environ.get('HUFU_WEB_CLIENT', SERVER.with_name('hufu'))).resolve()
CHROMIUM = os.environ.get('HUFU_CHROMIUM')
ENV = {k:v for k,v in os.environ.items() if not k.startswith('HUFU_') and not k.lower().endswith('proxy')}
EXPECT_EXPIRY = os.environ.get('HUFU_TEST_REAL_STEP_UP_EXPIRY') == '1'
SCREENSHOTS = os.environ.get('HUFU_SCREENSHOTS')


def command(*args, capture=True, **kw):
    return subprocess.run(
        list(map(str, args)), stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.PIPE, env=kw.pop('env',ENV), timeout=kw.pop('timeout',40), **kw
    )


def port_pair():
    with socket.socket() as a, socket.socket() as b:
        for s in (a,b): s.bind(('127.0.0.1',0))
        return a.getsockname()[1],b.getsockname()[1]


@contextmanager
def git_backend(work):
    """The temporary HTTPS endpoint authenticates a synthetic, shared test token."""
    root=work/'upstream'
    project=root/'team'
    project.mkdir(parents=True)
    src=work/'git-src'
    git_env=dict(ENV, HOME=str(work), GIT_CONFIG_NOSYSTEM='1', GIT_TERMINAL_PROMPT='0')
    command('git','init','-b','main',src,env=git_env,check=True)
    hashes={}
    for name in ('first','second','third'):
        command('git','-C',src,'-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                'commit','--allow-empty','-m',f'{name} local fixture',env=git_env,check=True)
        command('git','clone','--bare',src,project/f'{name}.git',env=git_env,check=True)
        hashes[name]=command('git','-C',src,'rev-parse','HEAD',env=git_env,check=True).stdout.strip()
    cert=work/'upstream.crt'
    key=work/'upstream.key'
    command('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1',
            '-addext','subjectAltName=IP:127.0.0.1','-out',cert,'-keyout',key,check=True)
    pat=secrets.token_urlsafe(40)
    basic='Basic '+base64.b64encode(f'fixture:{pat}'.encode()).decode()
    forwarded=[]
    inventory_reads=[]
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path=='/api/v1/version':
                body=b'{"version":"1.26.4"}'
                self.send_response(200)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.headers.get('Authorization') not in (basic,'token '+pat):
                self.send_response(401)
                self.send_header('WWW-Authenticate','Basic realm="fixture"')
                self.end_headers()
                return
            path,_,query=self.path.partition('?')
            if path=='/api/v1/packages/team':
                if 'type=npm' not in query:
                    self.send_response(400)
                    self.end_headers()
                    return
                inventory_reads.append(path)
                rows=[{'name':'@team/toolkit','type':'npm'},{'name':'@other/same-server','type':'npm'}] if 'page=1' in query else []
                body=json.dumps(rows).encode()
                self.send_response(200)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path in ('/api/v1/user/repos','/api/v1/repos/search'):
                inventory_reads.append(path)
                rows=[{'name':name, 'full_name':'team/'+name,
                       'owner':{'login':'team'}, 'private':True} for name in hashes]
                if 'page=2' in query:
                    rows=[]
                body=json.dumps({'ok':True,'data':rows} if path.endswith('/search') else rows).encode()
                self.send_response(200)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            forwarded.append(path)
            p=command('git','http-backend',env=dict(git_env,
                GIT_PROJECT_ROOT=str(root),GIT_HTTP_EXPORT_ALL='1', PATH_INFO=path,
                QUERY_STRING=query,REQUEST_METHOD='GET',HTTP_GIT_PROTOCOL=self.headers.get('Git-Protocol',''),
                REMOTE_USER='fixture',SERVER_PROTOCOL='HTTP/1.1',REMOTE_ADDR='127.0.0.1'),check=True)
            headers,body=p.stdout.split(b'\r\n\r\n',1)
            status=200
            pairs=[]
            for line in headers.splitlines():
                k,v=line.decode().split(':',1)
                if k.lower()=='status': status=int(v.strip().split()[0])
                else: pairs.append((k,v.strip()))
            self.send_response(status)
            for k,v in pairs: self.send_header(k,v)
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *_args):
            pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert,key)
    server.socket=context.wrap_socket(server.socket,server_side=True)
    runner=threading.Thread(target=server.serve_forever,daemon=True)
    runner.start()
    try:
        yield f'https://127.0.0.1:{server.server_port}',cert,pat,hashes,forwarded,inventory_reads
    finally:
        server.shutdown()
        runner.join(timeout=5)
        server.server_close()


def run(browser, admin, tunnel_port, work, git):
    origin,_,pat,hashes,forwarded,inventory_reads=git
    context=browser.new_context(viewport={'width':1280,'height':970},reduced_motion='reduce')
    sealed=[]
    context.route('**/*',lambda r: r.continue_() if r.request.url.startswith(admin+'/') else
                  (sealed.append(r.request.url.split('?')[0]),r.abort())[-1])
    page=context.new_page()
    expect.set_options(timeout=16000)
    seen=[]
    page.on('request', lambda r: seen.append((r.method,r.url.split('/api/v1',1)[-1]))
            if r.url.startswith(admin+'/api/v1/') else None)
    form=page.locator('#modalBody')
    submit=page.locator('#modalSubmit')
    field=lambda name: form.locator(f'[name="{name}"]')
    prompt=field('admin_password')
    modal=page.locator('#modal')
    def request(path, method):
        return page.expect_response(lambda r:r.url==admin+'/api/v1'+path and r.request.method==method,timeout=42000)

    def nav(view):
        page.locator(f'#side [data-view="{view}"]').click()
        expect(page.locator('#view-'+view)).to_be_visible()

    def api(path):
        status,body=page.evaluate('''async path => {
            const response=await fetch('/api/v1'+path,{cache:'no-store'});
            return [response.status,await response.text()];
        }''',path)
        assert status==200,(path,status)
        assert pat not in body, 'upstream PAT exposed in a read response'
        return json.loads(body)

    def shot(name):
        if not SCREENSHOTS: return
        folder=Path(SCREENSHOTS)
        folder.mkdir(parents=True,exist_ok=True)
        assert page.locator('#credentialPanel').is_hidden()
        mask=page.locator('input[type=password],input[type=file],#accessCode,#accessCommand,#accessQr').all()
        page.screenshot(path=folder/(name+'.png'),animations='disabled',
                        mask=[el for el in mask if el.is_visible()],mask_color='#d5d8dd')

    def begin_provider(name,label='gitea'):
        nav('providers')
        page.locator(f'[data-platform-choice="{label}"]').click()
        page.locator('#providerWizardContinue').click()
        if field('name').is_hidden():
            form.locator('details.platform-notes summary').click()
        field('name').fill(name)
        if label=='gitea':
            field('base_url').fill(origin)
            field('username').fill('fixture')
            field('credential').fill(pat)
        expect(prompt).to_be_hidden()

    def finish_with_password(path,screenshot=None):
        before=seen.count(('POST',path))
        step_before=seen.count(('POST','/auth/step-up'))
        submit.click()
        expect(prompt).to_be_focused()
        assert seen.count(('POST',path))==before and seen.count(('POST','/auth/step-up'))==step_before
        if screenshot: shot(screenshot)
        prompt.fill(password)
        with request('/auth/step-up','POST') as step, request(path,'POST') as saved:
            submit.click()
        assert step.value.ok and saved.value.ok
        expect(modal).to_be_hidden()
        return saved.value.json()['id']

    def finish_direct(path,method,check_step=True):
        before=seen.count(('POST','/auth/step-up'))
        with request(path,method) as saved:
            submit.click()
        assert saved.value.ok, (path,method,saved.value.status)
        expect(modal).to_be_hidden()
        if check_step:
            assert seen.count(('POST','/auth/step-up'))==before, 'a live approval unexpectedly submitted the password again'
        return saved.value

    def start_policy(platform,device,name,action='git:pull'):
        nav('providers')
        # Inventory has multiple independent platforms and one expected exact caption.
        page.locator('#providerList .row').filter(has_text=platform).get_by_role('button',name='设置设备权限',exact=True).click()
        field('device_id').select_option(device)
        search=page.locator('#policy-resource-search')
        visible_inputs=form.locator('input[name="resource_pattern"]:visible')
        expect(search).to_be_visible()
        expect(visible_inputs).to_have_count(0)
        expect(search).to_have_role('combobox')
        search.fill(name.rsplit('/',1)[-1])
        option=page.locator('#policy-resource-options').get_by_role('option').filter(has_text=name)
        expect(option).to_be_visible(timeout=24000)
        if name.endswith('/first') and platform=='共享 Gitea 测试':
            shot('设备权限-搜索并选择仓库')
            search.press('ArrowDown')
            expect(search).to_have_attribute('aria-activedescendant', re.compile('.+'))
            search.press('Enter')
        else:
            option.click()
        if action:
            field(action).check()

    def exercise_checkbox(control, expected, *, screens=False):
        label=control.locator('xpath=..')
        baseline=control.is_checked()
        assert baseline==expected
        appearance=lambda: control.evaluate("input => getComputedStyle(input).appearance")
        style=lambda: control.evaluate("""input => {
            const checkbox=getComputedStyle(input),tick=getComputedStyle(input,'::before');
            return {background:checkbox.backgroundColor, border:checkbox.borderTopColor,
                size:checkbox.inlineSize, radius:checkbox.borderRadius, mark:tick.borderLeftWidth};
        }""")
        for width in (1280,390):
            page.set_viewport_size({'width':width,'height':970})
            for scheme in ('light','dark'):
                page.emulate_media(color_scheme=scheme)
                assert appearance()=='none'
                before=style()
                assert before['size']=='19px' and before['radius']=='5px'
                # The entire label remains a pointer target, and the native
                # input keeps its accessibility role and keyboard operation.
                label.click(position={'x':min(40,label.bounding_box()['width']-1),'y':label.bounding_box()['height']/2})
                toggled=style()
                assert control.is_checked()!=baseline and before['background']!=toggled['background']
                mark=before if baseline else toggled
                assert mark['mark']=='2px',mark
                control.focus()
                control.press('Space')
                assert control.is_checked()==baseline
                assert control.evaluate("el => el.matches(':focus-visible') && getComputedStyle(el).outlineStyle==='solid'")
                assert label.bounding_box()['height'] >= (40 if width==390 else 30)
                if screens:
                    shot(f'复选框-仓库权限-{scheme}-{width}')
        page.emulate_media(forced_colors='active')
        assert appearance()=='auto', 'forced colors should use the OS checkbox'
        control.press('Space')
        assert control.is_checked()!=baseline
        control.press('Space')
        assert control.is_checked()==baseline
        page.emulate_media(color_scheme='light',forced_colors='none')
        page.set_viewport_size({'width':1280,'height':970})
        control.evaluate("input => input.disabled=true")
        assert control.is_disabled()
        # Click the real label despite Playwright's own disabled-control guard.
        label.click(force=True,position={'x':min(40,label.bounding_box()['width']-1),'y':label.bounding_box()['height']/2})
        assert control.is_checked()==baseline
        control.evaluate("input => input.disabled=false")

    try:
        with request('/auth/first-run','POST') as first:
            page.goto(admin,wait_until='domcontentloaded',timeout=40000)
        assert first.value.status==204
        expect(page.locator('body')).to_have_attribute('data-console-state','ready')
        page.locator('#homePrimary').click()
        with request('/auth/password/reveal','POST') as reveal:
            page.locator('#revealCredentials').click()
        assert reveal.value.ok
        page.wait_for_function("document.getElementById('credentialPassword').textContent.length >= 16")
        password=page.locator('#credentialPassword').inner_text()
        assert len(password)>=16
        assert api('/session')['stepUpRemainingMs']==0

        begin_provider('共享 Gitea 测试')
        first_platform=finish_with_password('/providers','首次在最终提交时确认')
        start=time.monotonic()
        remaining=api('/session')['stepUpRemainingMs']
        assert 275000<=remaining<=300000, 'wrong server confirmation window'

        begin_provider('GitHub 共用安装','githubapp')
        field('app_id').fill('101')
        field('installation_id').fill('102')
        key=work/'synthetic-app.pem'
        command('openssl','genrsa','-traditional','-out',key,'2048',check=True)
        field('credential_file').set_input_files(key)
        app=finish_direct('/providers','POST').json()['id']
        after_reuse=api('/session')['stepUpRemainingMs']
        assert 0<after_reuse<remaining, 'successful action extended the confirmation window'
        expect(page.locator('#providerList')).to_contain_text('GitHub 共用安装')
        # Navigation current-state color is an independent visual cue; no left stripe.
        page.mouse.move(1040,38)
        for width,selector in [(1280,'#side'),(390,'#mobileTabs')]:
            page.set_viewport_size({'width':width,'height':970})
            for mode in ('light','dark'):
                page.emulate_media(color_scheme=mode)
                active=page.locator(selector+' [data-view="providers"]')
                idle=page.locator(selector+' [data-view="devices"]')
                expect(active).to_have_attribute('aria-current','page')
                expect(active).to_be_visible()
                styles=lambda el: el.evaluate('''button => {
                    const style=getComputedStyle(button);
                    return {bg:style.backgroundColor,left:style.borderLeftWidth,shadow:style.boxShadow};
                }''')
                a,b=styles(active),styles(idle)
                assert a['bg']!=b['bg'] and a['left']==b['left'] and a['shadow']==b['shadow']
        page.set_viewport_size({'width':1280,'height':970})
        page.emulate_media(color_scheme='light')
        print('PASS selected navigation uses a background, not a left stripe, in desktop and mobile themes',flush=True)
        print('PASS actual browser first submit prompts once; second provider creation uses the same window without extending it',flush=True)

        # Explicit private loopback allowance only in a disposable local database.
        # Production provider creation still refuses an arbitrary private route.
        with sqlite3.connect(work/'hufu.db',timeout=10) as db:
            result=db.execute("UPDATE providers SET config_json=json_set(config_json,'$.allow_private_network',json('true')) WHERE id=?",(first_platform,))
            assert result.rowcount==1

        nav('overview')
        page.locator('#homeDetails > summary').click()
        page.locator('#connectionSummary').click()
        access=page.locator('#accessCode').text_content().strip()
        pass_file=work/'client.pass'
        pass_file.touch(mode=0o600)
        pass_file.write_text(secrets.token_urlsafe(48))
        client_args=[CLIENT,'--data-dir',work/'client','--identity-file',work/'client.identity',
                     '--identity-passphrase-file',pass_file]
        cli_env=dict(ENV,HOME=str(work),GIT_CONFIG_NOSYSTEM='1',GIT_TERMINAL_PROMPT='0')
        enrolled=command(*client_args,'connect',access,'--json',env=cli_env)
        assert enrolled.returncode==0, 'real CLI enrollment did not create a request'
        binding=json.loads(enrolled.stdout)
        assert binding.get('server')==f'127.0.0.1:{tunnel_port}'
        nav('devices')
        pending=api('/devices')['pending_bind_requests']
        assert len(pending)==1
        page.locator('#pendingList').get_by_role('button',name='核对设备',exact=True).click()
        field('code').fill(binding['code'])
        finish_direct('/devices/'+pending[0]['id']+'/approve','POST')
        devices=api('/devices')['devices']
        assert len(devices)==1
        device=devices[0]['id']
        assert not api('/policies')
        def read_repo(name,expected):
            repo=f'{origin}/team/{name}.git'
            proc=command(*client_args,'--server',f'127.0.0.1:{tunnel_port}','exec','--provider',first_platform,'--upstream',origin+'/',
                         '--','git','-c','protocol.version=0','ls-remote',repo,'refs/heads/main',env=cli_env)
            assert pat.encode() not in (proc.stdout+proc.stderr), 'upstream PAT appeared in client output'
            if expected:
                assert proc.returncode==0 and proc.stdout.strip()==hashes[name]+b'\trefs/heads/main', (
                   name,'native Git read did not return fixture ref',
                   '403' if b'403' in proc.stderr else '401' if b'401' in proc.stderr else
                   '502' if b'502' in proc.stderr else 'other')
            else:
                assert proc.returncode!=0 and b'403' in (proc.stdout+proc.stderr), ('ungranted native Git read was not denied',proc.returncode)

        read_repo('first',False)
        assert not forwarded, 'unauthorized read reached the fixture'
        # Typing a string (even one that exactly names a listed resource) is a
        # search only. Mutations require explicitly choosing the option.
        nav('providers')
        page.locator('#providerList .row').filter(has_text='共享 Gitea 测试').get_by_role('button',name='设置设备权限',exact=True).click()
        field('device_id').select_option(device)
        expect(form.get_by_role('checkbox',name='拉取代码',exact=True)).not_to_be_checked()
        expect(form.get_by_role('checkbox',name='推送代码',exact=True)).not_to_be_checked()
        field('git:pull').check()
        search=page.locator('#policy-resource-search')
        page.locator('#policy-resource-toggle').click()
        expect(page.locator('#policy-resource-options').get_by_role('option')).to_have_count(3)
        expect(search).to_have_attribute('aria-expanded','true')
        shot('设备权限-不输入直接选择')
        search.press('Escape')
        expect(modal).to_be_visible()
        expect(search).to_have_attribute('aria-expanded','false')
        search.fill('team/first')
        expect(page.locator('#policy-resource-options').get_by_role('option').filter(has_text='team/first')).to_be_visible()
        before=seen.count(('POST','/policies'))
        if submit.is_enabled():
            submit.click()
        assert seen.count(('POST','/policies'))==before and not api('/policies')
        if not modal.is_hidden():
            page.locator('#modalClose').click()
        for name in ('first','second'):
            start_policy('共享 Gitea 测试',device,'team/'+name)
            expect(field('provider_id')).to_have_value(first_platform)
            expect(field('git:push')).not_to_be_checked()
            finish_direct('/policies','POST')
            read_repo(name,True)
        before=len(forwarded)
        read_repo('third',False)
        assert len(forwarded)==before, 'ungranted third repo reached the fixture'
        # CLI opt-in alone must not turn a read grant into a write grant.
        rejected=command(*client_args,'--server',f'127.0.0.1:{tunnel_port}','exec',
            '--provider',first_platform,'--upstream',origin+'/','--allow-push','--',
            'git','-C',work/'git-src','push',origin+'/team/first.git','HEAD:refs/heads/must-not-exist',
            env=cli_env)
        assert rejected.returncode!=0 and b'403' in (rejected.stdout+rejected.stderr), 'read-only grant did not reject native Git push'
        assert len(forwarded)==before, 'read-only push reached the fixture'
        policies=api('/policies')
        tracked=[p for p in policies if p['provider_id']==first_platform]
        assert len(tracked)==2 and {p['resource_pattern'] for p in tracked}=={'team/first','team/second'}
        assert all(p['actions']==['git:pull'] for p in tracked)
        assert inventory_reads, 'Gitea choices did not come from the authenticated inventory'
        print('PASS catalog-backed choice only, keyboard selection, and actual scope enforcement',flush=True)
        print('PASS native CLI enrollment, approval and default deny; one shared platform PAT grants git:pull for two repos, third repo and push denied before upstream',flush=True)

        nav('providers')
        row=page.locator('#providerList .row').filter(has_text='GitHub 共用安装')
        row.get_by_text('平台管理',exact=True).click()
        row.get_by_role('button',name='登记仓库',exact=False).click()
        field('repositories').fill('team/first=5001\nteam/second=5002')
        finish_direct('/providers/'+app+'/config','PUT')
        providers=api('/providers')
        saved=next(p for p in providers if p['id']==app)
        assert saved['config']['repositories']=={'team/first':5001,'team/second':5002}
        start_policy('GitHub 共用安装',device,'team/first')
        expect(field('provider_id')).to_have_value(app)
        github_items=api('/providers/'+app+'/resources')['items']
        assert {'team/first','team/second'}.issubset({item['name'] for item in github_items})
        exercise_checkbox(field('git:pull'), True, screens=True)
        shot('同一GitHub平台按仓库授权')
        expect(field('git:push')).not_to_be_checked()
        finish_direct('/policies','POST')
        start_policy('GitHub 共用安装',device,'team/second')
        finish_direct('/policies','POST')
        assert len([p for p in api('/policies') if p['provider_id']==app])==2
        print('PASS one GitHub App saved without repositories; two then registered and granted separately in UI (no real GitHub account)',flush=True)

        begin_provider('Gitea 私有软件包','npm')
        field('base_url').fill(origin+'/api/packages/team/npm/')
        field('credential').fill(pat)
        registry=finish_direct('/providers','POST').json()['id']
        with sqlite3.connect(work/'hufu.db',timeout=10) as db:
            assert db.execute("UPDATE providers SET config_json=json_set(config_json,'$.allow_private_network',json('true')) WHERE id=?",(registry,)).rowcount==1
        available=api('/providers/'+registry+'/resources')
        assert available['complete'] and {'@team/toolkit','@other/same-server'}=={a['name'] for a in available['items']}
        assert '/api/v1/packages/team' in inventory_reads
        page.set_viewport_size({'width':390,'height':844})
        expect(page.locator('#view-providers')).to_be_visible()
        page.locator('#providerList .row').filter(has_text='Gitea 私有软件包').get_by_role('button',name='设置设备权限',exact=True).click()
        field('device_id').select_option(device)
        search=page.locator('#policy-resource-search')
        expect(form.get_by_role('checkbox',name='安装 npm 包',exact=True)).not_to_be_checked()
        expect(form.get_by_role('checkbox',name='发布 npm 包',exact=True)).not_to_be_checked()
        search.fill('toolkit')
        option=page.locator('#policy-resource-options').get_by_role('option').filter(has_text='@team/toolkit')
        expect(option).to_be_visible()
        assert option.evaluate("el=>getComputedStyle(el).textAlign")=='left'
        assert page.evaluate("document.documentElement.scrollWidth===innerWidth")
        shot('设备权限-手机端直接点选npm包')
        option.click()
        expect(page.locator('#policy-resource-selected')).to_contain_text('@team/toolkit')
        field('provider_id').select_option(first_platform)
        expect(page.locator('#policy-resource-selected')).to_be_hidden()
        field('provider_id').select_option(registry)
        search.fill('toolkit')
        option.click()
        field('npm:install').check()
        finish_direct('/policies','POST')
        expect(page.locator('#policyList')).to_contain_text('安装 npm 包')
        row=next(p for p in api('/policies') if p['provider_id']==registry)
        assert row['resource_pattern']=='@team/toolkit' and row['actions']==['npm:install']
        page.set_viewport_size({'width':1280,'height':970})
        print('PASS mobile npm selection, left alignment, provider-change reset, and exact read-only grant',flush=True)

        nav('providers')
        page.locator('#dockerChoices summary').click()
        page.locator('[data-platform-choice="docker-hub"]').click()
        page.locator('#providerWizardContinue').click()
        exercise_checkbox(field('approve_docker_auth'), False)
        shot('复选框-Docker换票确认')
        page.locator('#modalClose').click()
        expect(modal).to_be_hidden()
        print('PASS branded checkbox: GitHub policy and Docker consent, desktop/mobile, light/dark, native label and Space, disabled, forced colors',flush=True)

        # Create a local configuration only; no Docker Hub token exchange.
        if page.locator('[data-platform-choice="docker-hub"]').is_hidden():
            page.locator('#dockerChoices summary').click()
        begin_provider('Docker 镜像权限演示','docker-hub')
        field('oci_username').fill('fixture')
        field('credential').fill(pat)
        field('approve_docker_auth').check()
        docker=finish_direct('/providers','POST').json()['id']
        docker_row=page.locator('#providerList .row').filter(has_text='Docker 镜像权限演示')
        docker_row.get_by_text('平台管理',exact=True).click()
        docker_row.get_by_role('button',name='登记可选资源',exact=True).click()
        field('catalog_names').fill('fixture/image\nfixture/other')
        finish_direct('/providers/'+docker+'/registered-resources','POST')
        assert api('/providers/'+docker+'/registered-resources')==['fixture/image','fixture/other']
        assert not any(p['provider_id']==docker for p in api('/policies'))
        docker_row.get_by_role('button',name='设置设备权限',exact=True).click()
        expect(form.get_by_role('checkbox',name='拉取容器镜像',exact=True)).not_to_be_checked()
        expect(form.get_by_role('checkbox',name='推送容器镜像',exact=True)).not_to_be_checked()
        expect(form.get_by_role('checkbox',name=re.compile('软件包'))).to_have_count(0)
        field('device_id').select_option(device)
        page.locator('#policy-resource-toggle').click()
        options=page.locator('#policy-resource-options').get_by_role('option')
        expect(options).to_have_count(2)
        expect(options.first).to_contain_text('管理员登记，未验证实际访问')
        shot('虎符-Docker资源点选')
        options.filter(has_text='fixture/image').click()
        field('oci:pull').check()
        finish_direct('/policies','POST')
        assert any(p['provider_id']==docker and p['resource_pattern']=='fixture/image' and p['actions']==['oci:pull'] for p in api('/policies'))
        # Removing a declaration keeps the old grant, but the old grant alone
        # must not be presented as a new authorization choice.
        if not docker_row.locator('details.provider-management').get_attribute('open'):
            # Presence checked with DOM property; empty string is valid open.
            if not docker_row.locator('details.provider-management').evaluate('el=>el.open'):
                docker_row.get_by_text('平台管理',exact=True).click()
        docker_row.get_by_role('button',name='登记可选资源',exact=True).click()
        field('catalog_remove').select_option('fixture/image')
        finish_direct('/providers/'+docker+'/registered-resources','DELETE')
        assert any(p['provider_id']==docker for p in api('/policies'))
        docker_row.get_by_role('button',name='设置设备权限',exact=True).click()
        page.locator('#policy-resource-toggle').click()
        expect(options).to_have_count(1)
        expect(options.first).to_contain_text('fixture/other')
        page.locator('#modalClose').click()
        expect(modal).to_be_hidden()
        print('PASS Docker local setup, registration without grant, exact resource selection, explicit pull-only policy, removal leaves existing policy and hides historical choice from new grants',flush=True)

        if EXPECT_EXPIRY:
            spent=time.monotonic()-start
            time.sleep(max(0,remaining/1000-spent+1.0))
            assert api('/session')['stepUpRemainingMs']==0, 'server did not expire the confirmation scope'
            begin_provider('再次确认后保存')
            finish_with_password('/providers')
            print('PASS five-minute confirmation expired on the real server and did not auto-submit the next change',flush=True)
        assert not sealed, 'browser attempted to leave loopback'
    finally:
        context.close()


def main():
    with tempfile.TemporaryDirectory(prefix='hufu-session-repo-scope-') as d:
        work=Path(d)
        a,t=port_pair()
        with git_backend(work) as git,(work/'server.log').open('w') as log:
            env=dict(ENV,SSL_CERT_FILE=str(git[1]),HUFU_IDENTITY_FILE=str(work/'server.identity'),
                     HUFU_IDENTITY_PASSPHRASE=secrets.token_urlsafe(48))
            proc=subprocess.Popen([SERVER,'serve','--web','--data-dir',work,'--admin-listen',f'127.0.0.1:{a}',
                                   '--tunnel-listen',f'127.0.0.1:{t}'],stdout=log,stderr=log,env=env)
            try:
                for _ in range(120):
                    assert proc.poll() is None, 'temporary hufud did not start'
                    if (work/'admin-tls.pem').is_file():
                        try:
                            with socket.create_connection(('127.0.0.1',a),timeout=.25): break
                        except OSError: pass
                    time.sleep(.12)
                pub=command('openssl','x509','-in',work/'admin-tls.pem','-pubkey','-noout',check=True).stdout
                der=command('openssl','pkey','-pubin','-outform','DER',input=pub,check=True).stdout
                pin=base64.b64encode(hashlib.sha256(der).digest()).decode()
                with sync_playwright() as p:
                    b=p.chromium.launch(**({'executable_path':CHROMIUM} if CHROMIUM else {}),headless=True,
                                        args=['--no-proxy-server','--ignore-certificate-errors-spki-list='+pin])
                    try: run(b,f'https://127.0.0.1:{a}',t,work,git)
                    finally: b.close()
            finally:
                proc.terminate()
                try: proc.wait(timeout=8)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()


if __name__=='__main__':
    main()
