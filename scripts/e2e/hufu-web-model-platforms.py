#!/usr/bin/env python3
# Model platform browser acceptance against a fresh loopback-only hufud.
import base64, hashlib, json, os, secrets, socket, subprocess, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
from lib.step_up import submit_protected

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get('HUFU_WEB_BINARY', ROOT/'dist/web/hufud')).resolve()
BROWSER = os.environ.get('HUFU_CHROMIUM')
CLIENT = Path(os.environ.get('HUFU_WEB_CLIENT', BINARY.with_name('hufu'))).resolve()
SCREENSHOTS = os.environ.get('HUFU_SCREENSHOTS')
def reserve():
    with socket.socket() as one, socket.socket() as two:
        one.bind(('127.0.0.1',0)); two.bind(('127.0.0.1',0))
        return one.getsockname()[1], two.getsockname()[1]

def capture(browser, base, work, tunnel_port):
    context = browser.new_context(viewport={'width': 1280, 'height': 900})
    page = context.new_page()
    expect.set_options(timeout=15000)
    external = []

    def local_only(route):
        if route.request.url.startswith(base + '/'):
            route.continue_()
        else:
            external.append(route.request.url)
            route.abort()

    context.route('**/*', local_only)

    def response(path, method):
        return page.expect_response(
            lambda r: r.url.split('?', 1)[0] == base + '/api/v1' + path
            and r.request.method == method,
            timeout=40000,
        )

    def shot(name, *, empty_form=False):
        if not SCREENSHOTS:
            return
        modal = page.locator('#modal')
        if empty_form:
            expect(modal).to_be_visible()
            assert modal.locator('input[type=password], input[type=file]').evaluate_all(
                'fields => fields.every(field => !field.value)'
            ), 'no sensitive field may be populated in a screenshot'
        else:
            assert not modal.is_visible()
        assert not page.locator('#credentialPanel').is_visible()
        output = Path(SCREENSHOTS)
        output.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=output/(name+'.png'), animations='disabled', full_page=True)

    def succeeded(result, action):
        assert result.ok, f'{action}: HTTP {result.status}'

    def submit_rechecked(path, method, password):
        result = submit_protected(page, base, response, path, method, password)
        succeeded(result, method + ' ' + path)
        expect(page.locator('#modal')).to_be_hidden()
        return result

    def nav(view, api_path):
        with response(api_path, 'GET') as request:
            page.locator('#side [data-view="' + view + '"]').click()
        succeeded(request.value, view)
        expect(page.locator('#view-' + view)).to_be_visible()
        return request.value

    def platform_choice(choice):
        page.locator(f'[data-platform-choice="{choice}"]').click()
        expect(page.locator('#modal')).to_be_visible()
        page.locator('#providerWizardContinue').click()
        return page.locator('#modalBody')

    try:
        with response('/auth/first-run', 'POST') as first:
            page.goto(base, wait_until='domcontentloaded')
        assert first.value.status == 204 and not first.value.body()
        expect(page.locator('body')).to_have_attribute('data-console-state', 'ready')
        expect(page.locator('#homePrimary')).to_have_attribute('data-home-action', 'security')
        page.locator('#homePrimary').click()
        with response('/auth/password/reveal', 'POST') as reveal:
            page.locator('#revealCredentials').click()
        succeeded(reveal.value, 'initial credential reveal')
        expect(page.locator('#credentialPanel')).to_be_visible()
        password = page.locator('#credentialPassword').inner_text()
        assert len(password) >= 16, 'no generated login key available'

        nav('overview', '/overview')
        expect(page.locator('#gatewayPort')).to_have_text(f'127.0.0.1:{tunnel_port}')
        page.locator('#homeDetails > summary').click()
        page.locator('#connectionSummary').click()
        expect(page.locator('#accessCode')).not_to_have_text('未提供')
        connect_command = page.locator('#accessCommand').text_content() or ''
        assert 'connect' in connect_command, 'first-time CLI instructions do not show connect'
        code = (page.locator('#accessCode').text_content() or '').strip()
        assert code
        def enroll(identity):
            pass_file = work / (identity + '.pass')
            pass_file.touch(mode=0o600)
            pass_file.write_text(secrets.token_urlsafe(48))
            connected = subprocess.run(
                [str(CLIENT), '--data-dir', str(work/identity),
                 '--identity-file', str(work/(identity+'.identity')),
                 '--identity-passphrase-file', str(pass_file), 'connect', code, '--json'],
                capture_output=True, timeout=15,
                env={key: val for key, val in os.environ.items() if not key.startswith('HUFU_')},
            )
            assert connected.returncode == 0, 'the CLI could not enroll from the console access code'
            binding = json.loads(connected.stdout)
            assert binding.get('server') == f'127.0.0.1:{tunnel_port}'
            return binding

        binding = enroll('client')
        nav('overview', '/overview')
        expect(page.locator('#homePrimary')).to_have_attribute('data-home-action', 'devices')
        shot('19-pending-home')
        with response('/devices', 'GET') as requests:
            page.locator('#homePrimary').click()
        succeeded(requests.value, 'open pending requests from the home action')
        pending = requests.value.json()['pending_bind_requests']
        assert len(pending) == 1
        with response('/devices/' + pending[0]['id'] + '/approve', 'POST') as approved:
            page.locator('#pendingList').get_by_role('button', name='核对设备', exact=True).click()
            page.locator('#modalBody [name="code"]').fill(binding['code'])
            page.locator('#modalSubmit').click()
        succeeded(approved.value, 'approve the test device')
        expect(page.locator('#modal')).to_be_hidden()
        devices = nav('devices', '/devices').json()['devices']
        assert len(devices) == 1

        nav('providers', '/providers')
        for driver, origin, label in (
            ('huggingface', 'https://huggingface.co', 'Hugging Face'),
            ('modelscope', 'https://www.modelscope.cn', 'ModelScope 魔搭'),
        ):
            page.locator('#providersTab').click()
            form = platform_choice('registry:' + driver)
            base_field = form.locator('[name="base_url"]')
            expect(base_field).to_have_value(origin)
            assert base_field.evaluate('input => input.readOnly || input.disabled')
            expect(form.locator('[name="credential"]')).to_have_value('')
            shot(driver + '-platform', empty_form=True)
            added = submit_rechecked('/providers', 'POST', password)
            payload = added.request.post_data_json
            assert payload['kind'] == 'registry' and payload['base_url'] == origin
            assert payload['config']['driver'] == driver and not payload.get('credential')
            provider_id = added.json()['id']
            expect(page.locator('#providerList')).to_contain_text(label)
            context.grant_permissions(['clipboard-read', 'clipboard-write'], origin=base)
            row = page.locator('#providerList .row').filter(has_text=label)
            row.locator('summary').click()
            row.get_by_role('button', name='复制下载命令示例').click()
            clipboard = page.evaluate('navigator.clipboard.readText()')
            assert clipboard == f'hufu model download --provider {provider_id} --driver {driver} --repo owner/model --file config.json --out config.json'
            page.locator('#providerNextAction').click()
            form = page.locator('#modalBody')
            expect(form.locator('[name="provider_id"]')).to_have_value(provider_id)
            form.locator('[name="device_id"]').select_option(devices[0]['id'])
            form.locator('[name="resource_pattern"]').fill('demo-team/sample-model')
            expect(form.locator('[name="model:download"]')).not_to_be_checked()
            assert form.locator('input[type=checkbox][name*=":"]').evaluate_all(
                'fields => fields.map(field => field.name)') == ['model:download']
            form.locator('[name="model:download"]').check()
            shot(driver + '-read-only-permission', empty_form=True)
            with response('/policies', 'POST') as created:
                page.locator('#modalSubmit').click()
            succeeded(created.value, driver + ' permission')
            policy = created.value.request.post_data_json
            assert policy['actions'] == ['model:download']
            assert policy['resource_pattern'] == 'demo-team/sample-model'
            assert policy['provider_id'] == provider_id and policy['device_id'] == devices[0]['id']
            expect(page.locator('#modal')).to_be_hidden()
            print('PASS ' + label + ': token optional, fixed HTTPS origin, exact read-only model permission', flush=True)
        assert not external, 'browser attempted to leave the loopback fixture'
    finally:
        context.close()
with tempfile.TemporaryDirectory(prefix='hufu-management-') as work:
    work=Path(work)
    ap,tp=reserve()
    base=f'https://127.0.0.1:{ap}'
    env={k:v for k,v in os.environ.items() if not k.startswith('HUFU_')}
    env.update(HUFU_IDENTITY_FILE=str(work/'server.identity'),HUFU_IDENTITY_PASSPHRASE=secrets.token_urlsafe(48))
    with (work/'server.log').open('w') as log:
        proc=subprocess.Popen([str(BINARY),'serve','--web','--data-dir',str(work),'--admin-listen',f'127.0.0.1:{ap}','--tunnel-listen',f'127.0.0.1:{tp}'],env=env,stdout=log,stderr=log)
        try:
            for i in range(100):
                assert proc.poll() is None, 'server failed to start'
                if (work/'admin-tls.pem').is_file():
                    try:
                        with socket.create_connection(('127.0.0.1',ap),timeout=.2): break
                    except OSError: pass
                time.sleep(.10)
            public=subprocess.check_output(['openssl','x509','-in',str(work/'admin-tls.pem'),'-pubkey','-noout'])
            der=subprocess.check_output(['openssl','pkey','-pubin','-outform','DER'],input=public)
            pin=base64.b64encode(hashlib.sha256(der).digest()).decode()
            with sync_playwright() as p:
                b=p.chromium.launch(**({'executable_path': BROWSER} if BROWSER else {}),headless=True,args=['--no-proxy-server','--ignore-certificate-errors-spki-list='+pin])
                capture(b, base, work, tp)
                b.close()
        finally:
            proc.terminate()
            proc.wait(timeout=8)
