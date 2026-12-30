#!/usr/bin/env python3
"""Verify each Hufu provider's first-connect UI against a clean loopback hufud.

Inputs and private key are disposable. No third-party browser traffic is allowed.
All 32 saves are real local API calls. Only the anonymous loopback DNS/TLS preflight
runs for real; additional network outcomes are simulated to exercise result wording.
No live upstream authentication, package operations or writes are performed.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time

from playwright.sync_api import TimeoutError as PlaywrightTimeout, expect, sync_playwright
from lib.step_up import submit_protected


ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get('HUFU_WEB_BINARY', ROOT / 'dist/web/hufud')).resolve()
CHROMIUM = os.environ.get('HUFU_CHROMIUM')
GIT = {
    'genericgit', 'gitlab', 'gitea', 'gitee', 'forgejo', 'bitbucket',
    'gitcode', 'cnb', 'codeup', 'codeberg',
}
OAUTH = {'oauth-' + value for value in ('gitlab', 'gitee', 'gitea', 'forgejo', 'bitbucket', 'gitcode')} | {'oauth2git'}
REGISTRIES = {'registry:' + value for value in (
    'pypi', 'cargo', 'maven', 'nuget', 'gems', 'composer', 'hex', 'huggingface', 'modelscope',
)}
MODELS = {'registry:huggingface', 'registry:modelscope'}
DOCKER = {'docker-hub', 'ghcr', 'docker-custom'}
PLATFORMS = GIT | OAUTH | REGISTRIES | DOCKER | {'githubapp', 'npm', 'vaultdyn'}
EXPECTED_KIND = {
    **dict.fromkeys(GIT, 'genericgit'),
    **dict.fromkeys(OAUTH, 'oauth2git'),
    **dict.fromkeys(REGISTRIES | DOCKER, 'registry'),
    'githubapp': 'githubapp', 'npm': 'npm', 'vaultdyn': 'vaultdyn',
}


def reserve():
    with socket.socket() as first, socket.socket() as second:
        first.bind(('127.0.0.1', 0))
        second.bind(('127.0.0.1', 0))
        return first.getsockname()[1], second.getsockname()[1]


def run(browser, base, work, selected):
    context = browser.new_context(viewport={'width': 1280, 'height': 900}, service_workers='block', reduced_motion='reduce')
    page = context.new_page()
    page.set_default_timeout(15000)
    page.set_default_navigation_timeout(45000)
    expect.set_options(timeout=15000)
    fixture = 'hufu-wizard-fixture-' + secrets.token_urlsafe(24)
    fake_key = work / 'browser-test-fixture.pem'
    subprocess.run(['openssl', 'genrsa', '-out', str(fake_key), '2048'], check=True, capture_output=True)
    route_errors, writes, navigations = [], [], []
    next_probe = []
    next_save = []

    def browser_gate(route):
        req = route.request
        if not req.url.startswith(base + '/'):
            route_errors.append('external browser request')
            return route.abort()
        path = req.url.removeprefix(base + '/api/v1')
        if req.method == 'POST' and path.startswith('/providers/') and path.endswith('/connectivity'):
            if req.post_data:
                route_errors.append('network test sent request body')
            if next_probe:
                response = next_probe.pop(0)
                return route.fulfill(status=response[0], json=response[1])
        if req.method == 'POST' and path == '/providers' and next_save:
            status = next_save.pop(0)
            return route.fulfill(status=status, json={'error': 'server_error'})
        if req.method not in {'GET', 'HEAD', 'OPTIONS'}:
            writes.append((req.method, path))
        if fixture in (req.post_data or '') and not (path == '/providers' or path.endswith('/credentials')):
            route_errors.append('fixture credential sent to unexpected API')
        return route.continue_()

    context.route('**/*', browser_gate)
    page.on('framenavigated', lambda frame: navigations.append(frame.url) if frame == page.main_frame else None)
    modal = page.locator('#modal')
    form = page.locator('#modalBody')
    prepare = page.locator('#providerWizardPrepare')
    next_panel = page.locator('#providerNextStep')
    provider_list = page.locator('#providerList')

    def response(path, method):
        return page.expect_response(
            lambda result: result.url == base + '/api/v1' + path and result.request.method == method,
            timeout=40000,
        )

    def field(name):
        return form.locator(f'[name="{name}"]')

    def click_next(keyboard=False):
        control = page.locator('#providerWizardContinue')
        expect(control).to_be_visible()
        control.press('Enter') if keyboard else control.click()
        expect(page.locator('#modalSubmit')).to_be_visible()
        expect(field('admin_password')).to_be_hidden()

    def close():
        page.keyboard.press('Escape')
        expect(modal).to_be_hidden()

    def start(platform=None, *, from_card=False):
        if from_card:
            if platform in DOCKER:
                group = page.locator('#dockerChoices')
                if group.get_attribute('open') is None:
                    group.locator('summary').click()
            trigger = page.locator(f'[data-platform-choice="{platform}"]')
        else:
            trigger = page.locator('#addProvider')
        trigger.click()
        expect(prepare).to_be_visible()
        chooser = field('platform')
        if not from_card and platform:
            chooser.select_option(platform)
        expect(field('admin_password')).to_be_hidden()
        assert prepare.inner_text().strip(), 'selected platform has no preparation guidance'
        check_width()
        return trigger

    def check_width():
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'), 'horizontal page overflow'
        dialog = modal.locator('[role="dialog"]')
        expect(dialog).to_be_visible()
        assert dialog.evaluate('''el => {
            const rect = el.getBoundingClientRect();
            return rect.left >= -1 && rect.right <= innerWidth + 1 && el.scrollWidth <= el.clientWidth + 1;
        }'''), 'horizontal modal overflow'

    def fill(platform):
        url = field('base_url')
        if not url.input_value():
            url.fill('https://127.0.0.1:1' if platform == 'genericgit' else 'https://example.test')
        if platform == 'githubapp':
            field('app_id').fill('101')
            field('installation_id').fill('102')
            field('repositories').fill('fixture/repository=103')
            field('credential_file').set_input_files(fake_key)
        elif platform in OAUTH:
            if not field('token_url').input_value():
                field('token_url').fill('https://example.test/oauth/token')
            field('client_id').fill('wizard-fixture-client')
            if not field('auth_scheme').input_value():
                field('auth_scheme').select_option('Basic')  # Synthetic fixture, not a vendor default.
            field('credential').fill(fixture)
            field('client_secret').fill(fixture + '-oauth')
        elif platform == 'vaultdyn':
            field('mount').fill('database')
            field('engine').select_option('database')
            field('role').fill('readonly')
            field('credential').fill(fixture)
        elif platform in DOCKER:
            if platform == 'docker-hub':
                field('approve_docker_auth').check()
            if platform == 'docker-custom':
                field('oci_username').fill('fixture-user')
                field('credential').fill(fixture)
        elif platform not in MODELS:
            field('credential').fill(fixture)

    def save(platform, password):
        try:
            saved = submit_protected(page, base, response, '/providers', 'POST', password)
        except PlaywrightTimeout as error:
            invalid = modal.locator(':invalid:visible').evaluate_all('els => els.map(el => el.name).filter(Boolean)')
            msg = page.locator('#modalError').inner_text() if page.locator('#modalError').is_visible() else ''
            raise AssertionError((platform, invalid, msg, writes[-3:])) from error
        assert saved.status == 201, ('provider create rejected', platform, saved.status, saved.json())
        payload = saved.request.post_data_json
        expected = EXPECTED_KIND[platform]
        assert payload['kind'] in ({'npm', 'registry'} if expected == 'npm' else {expected}), platform
        if platform in REGISTRIES:
            assert payload['config']['driver'] == platform.split(':')[1], platform
        assert 'admin_password' not in payload and password not in json.dumps(payload)
        assert fixture not in saved.text()
        expect(modal).to_be_hidden()
        expect(next_panel).to_be_visible()
        expect(next_panel).to_contain_text('保存')
        expect(next_panel).to_contain_text('设备')
        expect(page.locator('#providerNextTitle')).to_be_focused()
        assert fixture not in page.locator('body').inner_text()
        return saved.json()['id']

    try:
        with response('/auth/first-run', 'POST') as first:
            page.goto(base, wait_until='domcontentloaded')
        assert first.value.status == 204
        expect(page.locator('body')).to_have_attribute('data-console-state', 'ready')
        page.locator('#homePrimary').click()
        with response('/auth/password/reveal', 'POST') as revealed:
            page.locator('#revealCredentials').click()
        assert revealed.value.ok
        password = page.locator('#credentialPassword').inner_text()
        assert len(password) >= 16
        page.locator('#side [data-view="overview"]').click()
        page.locator('#homeConnectPlatform').click()
        expect(page.locator('#providersPanel')).to_be_visible()

        for width in (390, 320):
            page.set_viewport_size({'width': width, 'height': 782})
            opener = start('npm', from_card=True)
            click_next(keyboard=True)
            field('credential').fill(fixture)
            expect(field('credential')).to_have_attribute('type', 'password')
            field('credential').scroll_into_view_if_needed()
            expect(field('credential')).to_be_in_viewport(ratio=1)
            check_width()
            page.locator('#providerWizardBack').press('Enter')
            expect(prepare).to_be_visible()
            expect(field('admin_password')).to_be_hidden()
            assert fixture not in prepare.inner_text()
            click_next(keyboard=True)
            expect(field('credential')).to_have_value('')
            page.keyboard.press('Tab')
            assert modal.evaluate('el => el.contains(document.activeElement)'), 'Tab escaped modal'
            page.keyboard.press('Shift+Tab')
            assert modal.evaluate('el => el.contains(document.activeElement)'), 'Shift+Tab escaped modal'
            close()
            expect(opener).to_be_focused()
            assert not [p for p in writes if p == ('POST', '/providers')]
        print('PASS home entry and mobile 320/390: keyboard Next/Back, focus containment and restoration', flush=True)

        page.set_viewport_size({'width': 1280, 'height': 900})
        start()
        values = field('platform').locator('option').evaluate_all('options => options.map(option=>option.value).filter(Boolean)')
        assert len(values) == len(set(values)) == len(PLATFORMS)
        assert set(values) == PLATFORMS, (sorted(PLATFORMS - set(values)), sorted(set(values) - PLATFORMS))
        close()
        cards = set(page.locator('[data-platform-choice]').evaluate_all('nodes=>nodes.map(node=>node.dataset.platformChoice)'))

        ids = {}
        guides = {}
        for platform in sorted(selected, key=lambda key: (key != 'genericgit', key)):
            start(platform, from_card=platform in cards)
            guides[platform] = prepare.inner_text().strip()
            click_next()
            if platform == 'githubapp':
                field('app_id').fill('abc')
                field('installation_id').fill('102')
                field('repositories').fill('fixture/repository=103')
                field('credential_file').set_input_files(fake_key)
                count = len(writes)
                page.locator('#modalSubmit').click()
                expect(page.locator('#modalError')).to_contain_text('正整数')
                assert len(writes) == count, 'invalid app number triggered mutation'
            fill(platform)
            if platform == 'docker-hub':
                field('approve_docker_auth').uncheck()
                count = len(writes)
                page.locator('#modalSubmit').click()
                expect(page.locator('#modalError')).to_contain_text('auth.docker.io')
                assert len(writes) == count, 'missing consent triggered mutation'
                field('approve_docker_auth').check()
            ids[platform] = save(platform, password)
            print('PASS real first wizard save:', platform, flush=True)
        assert len(set(guides.values())) == len(selected), 'two platform guides are identical'
        assert len(set(ids.values())) == len(selected)
        assert len([v for v in writes if v == ('POST', '/providers')]) == len(selected)

        # An unknown write result is not treated as success or auto-retried with
        # cleared credentials. Use an existing retryable local route stub.
        start('registry:huggingface', from_card=True)
        click_next()
        field('credential').fill(fixture)
        next_save.append(503)
        failed_save = submit_protected(page, base, response, '/providers', 'POST', password)
        assert failed_save.status == 503
        expect(page.locator('#modalError')).to_contain_text('没能确认平台是否保存')
        expect(field('credential')).to_have_value('')
        expect(field('admin_password')).to_have_value('')
        close()
        # With no enrolled device, finishing a wizard offers device enrollment.
        expect(page.locator('#providerNextAction')).to_contain_text('设备')
        assert all('/policies' not in path for _, path in writes), 'wizard implicitly granted permission'

        # Save an isolated loopback endpoint once more for a real, no-network-skipping probe,
        # then drive the diagnostic failure/HTTP-401/success wording without hitting vendors.
        start('genericgit')
        click_next()
        fill('genericgit')
        field('name').fill('网络检测重试样例')
        probe_id = save('genericgit', password)
        check = page.locator('#providerNextCheck')
        display = page.locator('#providerNextResult')
        path = f'/providers/{probe_id}/connectivity'
        with response(path, 'POST') as private:
            check.click()
        assert private.value.ok and private.value.json()['outcome'] == 'private_address'
        expect(display).to_contain_text('内部')
        expect(check).to_be_enabled()
        for status, body, wording in (
            (503, {'error': 'provider_unavailable'}, '重试'),
            (200, {'outcome': 'dns'}, '域名'),
            (200, {'outcome': 'reached', 'http_status': 401}, '401'),
        ):
            next_probe.append((status, body))
            with response(path, 'POST'):
                check.click()
            expect(display).to_contain_text(wording)
            expect(check).to_be_enabled()
        assert '未发送' in display.inner_text() and '未验证' in display.inner_text(), '401 must not suggest credential validation'
        assert not next_probe

        page.locator("#viewAddedProviders").click()
        row = provider_list.locator('.provider-row').filter(has_text='网络检测重试样例')
        row.get_by_text('平台管理', exact=True).click()
        row.get_by_role('button', name='替换凭据', exact=True).click()
        expect(field('credential')).to_be_visible()
        expect(field('credential')).to_have_value('')
        expect(prepare).to_be_hidden()
        field('credential').fill(fixture + '-replacement')
        replaced = submit_protected(page, base, response, f'/providers/{probe_id}/credentials', 'PUT', password)
        assert replaced.status == 204
        expect(modal).to_be_hidden()
        assert fixture not in provider_list.inner_text()
        for action, enabled in (('暂停平台', False), ('恢复平台', True)):
            row.get_by_text('平台管理', exact=True).click()
            row.get_by_role('button', name=action, exact=True).click()
            changed = submit_protected(page, base, response, f'/providers/{probe_id}/status', 'PATCH', password)
            assert changed.status == 204, (action, changed.status)
            assert changed.request.post_data_json == {'enabled': enabled}
            expect(modal).to_be_hidden()
            expect(row).to_contain_text('已启用' if enabled else '已暂停')
        assert not route_errors, route_errors
        assert all(url.startswith(base) for url in navigations), navigations
        print(f'PASS {len(selected)} distinct entries with native config/step-up; anonymous network diagnostics fail safely/retry; existing credential replacement preserved; no private text or grants leaked', flush=True)
    finally:
        context.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--only', choices=sorted(PLATFORMS), action='append',
                        help='Run selected provider saves; repeat for a shard. Defaults to all platforms.')
    options = parser.parse_args()
    selected = set(options.only or PLATFORMS)
    with tempfile.TemporaryDirectory(prefix='hufu-wizard-qa-') as root:
        work = Path(root)
        admin, tunnel = reserve()
        env = {k: v for k, v in os.environ.items() if not k.startswith('HUFU_')}
        env.update(HUFU_IDENTITY_FILE=str(work/'server.identity'), HUFU_IDENTITY_PASSPHRASE=secrets.token_urlsafe(48))
        with (work/'server.log').open('w') as log:
            command = [str(BINARY), 'serve', '--web', '--data-dir', str(work),
                       '--admin-listen', f'127.0.0.1:{admin}', '--tunnel-listen', f'127.0.0.1:{tunnel}']
            process = subprocess.Popen(command, env=env, stdout=log, stderr=log)
            try:
                for attempt in range(150):
                    if process.poll() is not None:
                        raise RuntimeError('hufud stopped during startup')
                    if (work/'admin-tls.pem').is_file():
                        try:
                            with socket.create_connection(('127.0.0.1', admin), timeout=.2):
                                break
                        except OSError:
                            pass
                    time.sleep(.1)
                else:
                    raise RuntimeError('hufud did not become ready')
                key = subprocess.check_output(['openssl', 'x509', '-in', str(work/'admin-tls.pem'), '-pubkey', '-noout'])
                der = subprocess.check_output(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=key)
                pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(
                        executable_path=CHROMIUM, headless=True,
                        args=['--no-proxy-server', '--ignore-certificate-errors-spki-list=' + pin],
                    )
                    try:
                        run(browser, f'https://127.0.0.1:{admin}', work, selected)
                    finally:
                        browser.close()
            finally:
                process.terminate()
                process.wait(timeout=8)


if __name__ == '__main__':
    main()
