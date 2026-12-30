#!/usr/bin/env python3
# Management browser acceptance against a fresh loopback-only hufud.
import base64, hashlib, json, os, secrets, socket, subprocess, tempfile, time
from pathlib import Path
from playwright.sync_api import TimeoutError as PlaywrightTimeout, sync_playwright, expect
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
    fake = 'browser-local-fixture-' + secrets.token_urlsafe(24)
    external = []
    receipts = []
    page.on('response', lambda r: receipts.append((r.request.method, r.url.split('/api/v1', 1)[-1].split('?', 1)[0], r.status))
            if r.url.startswith(base + '/api/v1/') and r.request.method in {'POST', 'PATCH', 'PUT', 'DELETE'} else None)

    def local_only(route):
        if route.request.url.startswith(base + '/'):
            route.continue_()
        else:
            external.append(route.request.url)
            route.abort()

    context.route('**/*', local_only)

    def aligned_disclosure(group, *, single_column=False):
        expect(group).to_be_visible()
        assert group.evaluate("group => ['flex-start','start','flow-start'].includes(getComputedStyle(group).justifyContent)")
        rows = group.locator(':scope > button').evaluate_all('''items => items.map(item => {
            const range = document.createRange();
            range.selectNodeContents(item);
            const rect = item.getBoundingClientRect(), text = range.getBoundingClientRect();
            const style = getComputedStyle(item);
            return {x:rect.x,y:rect.y,right:rect.right, textX:text.x,
                    leftPad:parseFloat(style.paddingLeft), border:parseFloat(style.borderLeftWidth),
                    align:style.textAlign, justify:style.justifyContent};
        })''')
        assert rows and all(r['align'] == 'start' and r['right'] <= page.viewport_size['width'] + 1 for r in rows), rows
        assert all(r['justify'] in {'flex-start','start','flow-start'} for r in rows if r['justify'] != 'normal'), rows
        if single_column:
            assert len(rows) == 3 and len({r['x'] for r in rows}) == 1, rows
            assert all(a['y'] < b['y'] for a, b in zip(rows, rows[1:])), rows
            assert all(abs(r['textX'] - r['x'] - r['leftPad'] - r['border']) < 2 for r in rows), rows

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
        secret_values = [page.locator(sel) for sel in ('#accessCode','#accessCommand','#trustCommand','#accessQr') if page.locator(sel).is_visible()]
        page.screenshot(path=output/(name+'.png'), animations='disabled', full_page=True, mask=secret_values, mask_color='#dee3ea')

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

    def picker():
        with response('/providers', 'GET') as request:
            page.locator('#homeConnectPlatform').click()
        succeeded(request.value, 'open platform picker from home')
        expect(page.locator('#providersPanel')).to_be_visible()
        expect(page.locator('#platformPickerTitle')).to_be_focused()
        expect(page.locator('[data-platform-choice="githubapp"]')).to_be_visible()
        expect(page.locator('#platformSecondaryTitle')).to_be_visible()
        assert page.locator('#platformSecondaryTitle').evaluate('''title => {
            const first = title.closest('.platform-picker').querySelector('.platform-choices');
            return title.getBoundingClientRect().top - first.getBoundingClientRect().bottom >= 12;
        }'''), 'main and additional platform choices need visible separation'
        logos = page.locator('#providersPanel .platform-brand img')
        expect(logos).to_have_count(9)
        sources = logos.evaluate_all('imgs => imgs.map(img => img.src)')
        assert set(sources) == {
            base + '/assets/brands/' + platform + '.svg'
            for platform in ('github','npm','docker','gitea','pypi','model-repository')
        } | {base + '/assets/brands/gitee.ico', base + '/assets/brands/gitlab.png'}, 'platform logos must be bundled, same-origin assets'
        for logo in logos.all():
            assert logo.evaluate('''async img => {
                try { await img.decode(); }
                catch { return false; }
                return img.naturalWidth > 0 && img.naturalHeight > 0;
            }'''), 'a bundled logo could not be decoded by Chromium'

    def platform_choice(choice):
        page.locator(f'[data-platform-choice="{choice}"]').click()
        expect(page.locator('#modal')).to_be_visible()
        page.locator('#providerWizardContinue').click()
        return page.locator('#modalBody')

    def close_platform_form():
        page.keyboard.press('Escape')
        expect(page.locator('#modal')).to_be_hidden()

    def fits_width():
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        dialog = page.locator('#modal [role="dialog"]')
        if dialog.is_visible():
            assert dialog.evaluate('''el => {
                const bounds = el.getBoundingClientRect();
                return bounds.left >= 0 && bounds.right <= innerWidth + 1
                    && el.scrollWidth <= el.clientWidth + 1;
            }'''), 'platform form has horizontal overflow'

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
        picker()
        fits_width()
        expect(page.locator('#toast')).to_be_hidden(timeout=9000)
        shot('19-platform-picker-from-home')
        github = platform_choice('githubapp')
        expect(github.locator('[name="credential_file"]')).to_be_visible()
        expect(github.locator('[name="base_url"]')).to_have_value('https://github.com')
        shot('23-github-config-form', empty_form=True)
        # Horizontal phones and short browser windows still need a usable form
        # body, an always-visible footer, and a comfortably sized close target.
        for width, height in ((568, 320), (320, 300), (1280, 300)):
            page.set_viewport_size({'width':width,'height':height})
            expect(page.locator('#modalSubmit')).to_be_in_viewport(ratio=1)
            expect(page.locator('#modalClose')).to_be_in_viewport(ratio=1)
            assert page.locator('#modalClose').bounding_box()['height'] >= 44
            assert page.locator('#modalBody').evaluate('el => el.clientHeight >= 104')
            expect(page.locator('#modalBody [name="admin_password"]')).to_be_hidden()
        page.set_viewport_size({'width':1280,'height':900})
        close_platform_form()
        npm = platform_choice('npm')
        expect(npm.locator('[name="credential"]')).to_be_visible()
        expect(npm.locator('[name="base_url"]')).to_have_value('https://registry.npmjs.org')
        close_platform_form()
        expect(page.locator('[data-platform-choice="docker-hub"]')).to_be_hidden()
        page.locator('#dockerChoices > summary').click()
        aligned_disclosure(page.locator('.platform-docker-options'), single_column=True)
        hub = platform_choice('docker-hub')
        expect(hub.locator('[name="base_url"]')).to_have_value('https://registry-1.docker.io')
        expect(hub.locator('[name="oci_username"]')).to_be_visible()
        expect(hub.locator('[name="approve_docker_auth"]')).not_to_be_checked()
        shot('24-docker-hub-config-form', empty_form=True)
        close_platform_form()
        ghcr = platform_choice('ghcr')
        expect(ghcr.locator('[name="base_url"]')).to_have_value('https://ghcr.io')
        assert ghcr.locator('[name="base_url"]').get_attribute('readonly') is not None
        expect(ghcr.locator('[name="oci_token_host"]')).to_have_count(0)
        close_platform_form()
        custom = platform_choice('docker-custom')
        expect(custom.locator('[name="base_url"]')).to_have_value('')
        expect(custom.locator('[name="credential"]')).to_be_visible()
        expect(custom.locator('[name="oci_username"]')).to_be_visible()
        expect(custom.locator('[name="oci_token_host"]')).to_have_value('')
        close_platform_form()
        for choice, url in (
            ('gitlab', 'https://gitlab.com'),
            ('gitea', ''),
            ('gitee', 'https://gitee.com'),
            ('registry:pypi', 'https://pypi.org'),
        ):
            current = platform_choice(choice)
            endpoint = current.locator('[name="base_url"]')
            expect(endpoint).to_have_value(url)
            if choice == 'gitea':
                expect(endpoint).to_be_visible()
                expect(endpoint).to_have_attribute('required', '')
                expect(endpoint).to_be_editable()
                shot('26-self-hosted-gitea-config', empty_form=True)
            if choice == 'gitlab':
                expect(endpoint).to_be_hidden()
                current.locator('details.platform-notes summary').click()
                expect(endpoint).to_be_editable()
                endpoint.fill('https://gitlab.example.test')
                expect(endpoint).to_have_value('https://gitlab.example.test')
            close_platform_form()
        if page.locator('#dockerChoices').get_attribute('open') is not None:
            page.locator('#dockerChoices > summary').click()
        for width in (390, 320):
            page.set_viewport_size({'width':width,'height':844})
            page.locator('#mobileTabs [data-view="overview"]').click()
            picker()
            fits_width()
            if width == 390:
                shot('20-mobile-platform-picker')
            page.locator('#dockerChoices > summary').click()
            aligned_disclosure(page.locator('.platform-docker-options'), single_column=True)
            page.locator('#dockerChoices > summary').click()
            mobile_npm = platform_choice('npm')
            expect(mobile_npm.locator('[name="credential"]')).to_be_visible()
            fits_width()
            if width == 390:
                shot('25-mobile-npm-config-form', empty_form=True)
            close_platform_form()
        page.set_viewport_size({'width':1280,'height':900})
        print('PASS all nine bundled platform icons decode; GitHub, npm, Docker and four common platforms open; desktop, 390px and 320px fit', flush=True)

        page.locator('#addProvider').click()
        chooser = page.locator('#modalBody [name="platform"]')
        for option, url, username in (
            ('bitbucket', 'https://bitbucket.org', 'x-bitbucket-api-token-auth'),
            ('cnb', 'https://cnb.cool', 'cnb'),
            ('codeup', '', ''),
        ):
            chooser.select_option(option)
            page.locator('#providerWizardContinue').click()
            expect(page.locator('#modalBody [name="base_url"]')).to_have_value(url)
            expect(page.locator('#modalBody [name="username"]')).to_have_value(username)
            page.locator('#providerWizardBack').click()
        chooser.select_option('genericgit')
        page.locator('#providerWizardContinue').click()
        page.locator('#modalBody [name="credential"]').fill(fake)
        page.locator('#modalBody [name="base_url"]').fill('https://127.0.0.1:1')
        provider = submit_rechecked('/providers', 'POST', password).json()['id']
        expect(page.locator('#providerList')).to_contain_text('其他 Git 服务')
        assert fake not in page.locator('#providerList').inner_text(), 'platform list exposed credentials'
        expect(page.locator('#providerNextStep')).to_be_visible()
        expect(page.locator('#providerNextStep')).to_contain_text('保存')
        shot('21-platform-saved-no-device')
        with response('/devices', 'GET') as switch_to_devices:
            page.locator('#providerNextAction').click()
        succeeded(switch_to_devices.value, 'new platform without devices takes user to devices')
        expect(page.locator('#view-devices')).to_be_visible()
        nav('providers', '/providers')
        platform_list = page.locator('#providerList')
        page.locator('#viewAddedProviders').click()
        expect(page.locator('#providerInventoryTitle')).to_be_focused()
        provider_search = page.get_by_role('searchbox', name='查找已添加的平台')
        expect(provider_search).to_be_visible()
        provider_search.fill('不存在的平台或网址')
        expect(platform_list).not_to_contain_text('其他 Git 服务')
        provider_search.fill('127.0.0.1')
        expect(platform_list).to_contain_text('其他 Git 服务')
        provider_search.clear()
        expect(platform_list.locator('details[open]')).to_have_count(0)
        platform_list.get_by_text('平台管理', exact=True).click()
        aligned_disclosure(platform_list.locator('.provider-manage-actions'))
        context.grant_permissions(['clipboard-read', 'clipboard-write'], origin=base)
        expect(platform_list).to_contain_text(f'平台编号：{provider}')
        platform_list.get_by_role('button', name='复制平台编号', exact=True).click()
        assert page.evaluate('navigator.clipboard.readText()') == provider
        print('PASS provider ID is visible and clipboard contains only the ID', flush=True)
        shot('28-provider-id-for-device-smoke')
        with response('/providers/' + provider + '/connectivity', 'POST') as network:
            platform_list.get_by_role('button', name='检查平台网络', exact=True).click()
        succeeded(network.value, 'provider network check')
        assert network.value.json() == {'outcome':'private_address'}
        expect(platform_list).to_contain_text('安全检查不会主动连接')
        if SCREENSHOTS:
            expect(page.locator('#toast')).to_be_hidden(timeout=7000)
            platform_list.screenshot(path=Path(SCREENSHOTS)/'29-provider-connectivity-status.png', animations='disabled')
        print('PASS provider readiness reports blocked private target without attempting a connection', flush=True)
        platform_list.get_by_role('button', name='替换凭据', exact=True).click()
        second_fixture='browser-replacement-fixture-'+secrets.token_urlsafe(18)
        page.locator('#modalBody [name="credential"]').fill(second_fixture)
        submit_rechecked('/providers/' + provider + '/credentials', 'PUT', password)
        assert second_fixture not in platform_list.inner_text()
        for button, state in [('暂停平台', '已暂停'), ('恢复平台', '已启用')]:
            platform_list.get_by_text('平台管理', exact=True).click()
            platform_list.get_by_role('button', name=button, exact=True).click()
            submit_rechecked('/providers/' + provider + '/status', 'PATCH', password)
            expect(platform_list).to_contain_text(state)
            if state == '已暂停': shot('14-platform-paused')
        print('PASS platform added, credential replaced, paused and restored; neither credential is echoed', flush=True)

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
        device_list = page.locator('#deviceList')
        expect(device_list.locator('details[open]')).to_have_count(0)
        device_list.get_by_text('更多操作', exact=True).click()
        aligned_disclosure(device_list.locator('.device-secondary'))
        device_list.get_by_role('button', name='修改名称', exact=True).click()
        page.locator('#modalBody [name="name"]').fill('测试办公电脑')
        with response('/devices/' + devices[0]['id'], 'PATCH') as renamed:
            page.locator('#modalSubmit').click()
        succeeded(renamed.value, 'rename the approved device')
        expect(page.locator('#modal')).to_be_hidden()
        expect(device_list).to_contain_text('测试办公电脑')
        for button, endpoint, text in [('暂停连接', 'pause', '已暂停'), ('恢复连接', 'resume', '已允许连接')]:
            device_list.get_by_text('更多操作', exact=True).click()
            device_list.get_by_role('button',name=button,exact=True).click()
            with response('/devices/' + devices[0]['id'] + '/' + endpoint, 'POST') as transitioned:
                page.locator('#modalSubmit').click()
            succeeded(transitioned.value, 'device ' + endpoint)
            expect(page.locator('#modal')).to_be_hidden()
            expect(device_list).to_contain_text(text)

        enroll('rejected-client')
        second = nav('devices', '/devices').json()['pending_bind_requests']
        assert len(second) == 1
        page.locator('#pendingList').get_by_role('button', name='拒绝申请', exact=True).click()
        with response('/devices/' + second[0]['id'] + '/reject', 'POST') as rejected:
            page.locator('#modalSubmit').click()
        succeeded(rejected.value, 'reject the second enrollment')
        expect(page.locator('#modal')).to_be_hidden()
        expect(page.locator('#pendingList').get_by_role('button', name='拒绝申请', exact=True)).to_have_count(0)
        shot('15-device-renamed-and-request-rejected')
        print('PASS separate CLI enrollment identities support approval, rename and rejection', flush=True)
        providers = nav('providers', '/providers').json()
        if isinstance(providers, dict):
            providers = providers['providers']
        assert len(providers) == 1
        page.locator('#providersTab').focus()
        page.keyboard.press('ArrowRight')
        expect(page.locator('#policiesTab')).to_be_focused()
        expect(page.locator('#policyList')).to_contain_text('默认不允许')
        expect(page.locator('#policyDeviceFilter')).to_be_hidden()
        page.locator('#providersTab').click()
        npm = platform_choice('npm')
        npm.locator('[name="credential"]').fill('npm-' + fake)
        npm_added = submit_rechecked('/providers', 'POST', password)
        assert npm_added.request.post_data_json['kind'] in ('npm', 'registry')
        npm_id = npm_added.json()['id']
        expect(page.locator('#providerNextStep')).to_be_visible()
        shot('22-platform-saved-with-device')
        page.locator('#providerNextAction').click()
        form = page.locator('#modalBody')
        expect(form.locator('[name="provider_id"]')).to_have_value(npm_id)
        expect(form.locator('[name="device_id"]')).to_have_value('')
        expect(form.locator('[name="npm:install"]')).not_to_be_checked()
        expect(form.locator('[name="npm:publish"]')).not_to_be_checked()
        close_platform_form()
        page.locator('#policiesTab').click()
        expect(page.locator('#policyList')).to_contain_text('默认不允许')
        page.locator('#providersTab').click()
        expect(page.locator('#providersPanel')).to_be_visible()
        if page.locator('#dockerChoices').get_attribute('open') is None:
            page.locator('#dockerChoices > summary').click()
        docker = platform_choice('docker-hub')
        docker.locator('[name="oci_username"]').fill('hufu-demo-user')
        docker.locator('[name="credential"]').fill('docker-' + fake)
        page.locator('#modalSubmit').click()
        expect(page.locator('#modalError')).to_contain_text('auth.docker.io')
        expect(page.locator('#modal')).to_be_visible()
        docker.locator('[name="approve_docker_auth"]').check()
        docker.locator('[name="credential"]').fill('docker-' + fake)
        created_hub = submit_rechecked('/providers', 'POST', password)
        hub_payload = created_hub.request.post_data_json
        assert hub_payload['kind'] == 'registry'
        assert hub_payload['base_url'] == 'https://registry-1.docker.io'
        assert hub_payload['config'] == {'driver': 'oci', 'token_hosts': ['auth.docker.io']}
        assert json.loads(hub_payload['credential']) == {'username': 'hufu-demo-user', 'token': 'docker-' + fake}
        expect(platform_list).to_contain_text('Docker Hub')
        assert fake not in platform_list.inner_text()
        print('PASS Docker Hub stores OCI config only after explicit approval of auth.docker.io; no upstream request', flush=True)
        platform_list.locator('.row').filter(has_text='其他 Git 服务').get_by_role('button', name='设置设备权限', exact=True).click()
        form = page.locator('#modalBody')
        expect(form.locator('[name="provider_id"]')).to_have_value(providers[0]['id'])
        expect(form.locator('[name="max_ttl_sec"]')).to_be_hidden()
        device_select = form.locator('[name="device_id"]')
        device_options = device_select.locator('option:not([value=""])')
        expect(device_options).to_have_count(1)
        device_select.select_option(device_options.first.get_attribute('value'))
        form.locator('[name="resource_pattern"]').fill('test-fixture/demo')
        expect(form.locator('[name="git:push"]')).not_to_be_checked()
        expect(form.locator('[name="git:pull"]')).not_to_be_checked()
        form.locator('[name="git:pull"]').check()
        with response('/policies', 'POST') as created:
            page.locator('#modalSubmit').click()
        succeeded(created.value, 'create read-only policy')
        assert created.value.request.post_data_json['actions'] == ['git:pull']
        expect(page.locator('#modal')).to_be_hidden()
        page.locator('#policiesTab').click()
        expect(page.locator('#policyList')).to_contain_text('test-fixture/demo')
        shot('16-read-only-permission')
        page.locator('#policyList').get_by_role('button', name='修改权限', exact=True).click()
        form.get_by_text('更多设置', exact=True).click()
        form.locator('[name="enabled"]').uncheck()
        version = created.value.json()['id']
        with response('/policies/' + version, 'PUT') as updated:
            page.locator('#modalSubmit').click()
        succeeded(updated.value, 'disable policy')
        expect(page.locator('#modal')).to_be_hidden()
        expect(page.locator('#policyList')).to_contain_text('停用')
        print('PASS console access code enrolls via real CLI; explicit read-only policy can be disabled', flush=True)

        nav('overview', '/overview')
        enroll('pending-during-pause')
        nav('overview', '/overview')
        expect(page.locator('#homePrimary')).to_have_attribute('data-home-action', 'devices')
        for before, after, enabled in (
            ('访问未暂停', '访问已暂停', True),
            ('访问已暂停', '访问未暂停', False),
        ):
            expect(page.locator('#killState')).to_have_text(before)
            if enabled:
                page.locator('#killToggle').click()
            else:
                expect(page.locator('#homePrimary')).to_have_attribute('data-home-action', 'recover')
                page.locator('#homePrimary').click()
            submit_rechecked('/kill-switch', 'PUT', password)
            expect(page.locator('#killState')).to_have_text(after)
            with response('/kill-switch', 'GET') as state:
                page.reload(wait_until='domcontentloaded')
            succeeded(state.value, 'persisted pause state')
            assert state.value.json().get('enabled') is enabled
            expect(page.locator('#killState')).to_have_text(after)
            if enabled:
                expect(page.locator('#homePrimary')).to_have_attribute('data-home-action', 'recover')
                shot('17-emergency-paused')
            else:
                expect(page.locator('#homePrimary')).to_have_attribute('data-home-action', 'devices')
        print('PASS emergency pause and restore both require password confirmation; state survives reload', flush=True)

        audit = nav('audit', '/audit')
        expect(page.locator('#sseStatus')).to_contain_text('自动更新')
        rows = page.locator('#auditList details')
        expect(rows.first).to_be_visible()
        events = audit.json()
        if isinstance(events, dict):
            events = events.get('events', [])
        actions = [item.get('kind') or item.get('action') for item in events]
        assert {'provider.created', 'provider.paused', 'provider.resumed', 'device.rename', 'device.bind_reject'}.issubset(actions)
        assert actions.count('kill_switch_changed') == 2
        body = audit.text() + page.locator('#auditList').text_content()
        assert fake not in body and second_fixture not in body and password not in body, 'audit exposed fixture credentials'
        assert not external, 'browser attempted to leave the loopback fixture'
        shot('18-live-activity')
        print('PASS audit shows management activity with no fixture credentials and a live connection', flush=True)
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
