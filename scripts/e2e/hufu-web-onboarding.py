#!/usr/bin/env python3
# Browser acceptance for the real local hufud, with no precreated administrator.
import base64, hashlib, hmac, os, re, secrets, socket, struct, subprocess, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get('HUFU_WEB_BINARY', ROOT/'dist/web/hufud')).resolve()
BROWSER = os.environ.get('HUFU_CHROMIUM')
OUT = Path(os.environ.get('HUFU_SCREENSHOTS', '/tmp/hufu-frontend-screenshots'))
OUT.mkdir(parents=True, exist_ok=True)
def reserve():
    with socket.socket() as one, socket.socket() as two:
        one.bind(('127.0.0.1',0)); two.bind(('127.0.0.1',0))
        return one.getsockname()[1], two.getsockname()[1]
def totp(seed):
    key = base64.b32decode(seed+'='*((-len(seed))%8))
    mac = hmac.digest(key, struct.pack('>Q',int(time.time())//30), 'sha1')
    off = mac[-1]&15
    return f"{(int.from_bytes(mac[off:off+4],'big') & 0x7fffffff)%1000000:06d}"

def capture(b, base):
    ctx = b.new_context(viewport={'width':1440,'height':1000}, color_scheme='light', reduced_motion='reduce')
    pg = ctx.new_page()
    def shot(name):
        expect(pg.locator('#credentialPanel')).to_be_hidden()
        details=pg.locator('#connectionDetails')
        mask=[]
        if details.is_visible() and details.get_attribute('open') is not None:
            mask=[pg.locator(x) for x in ('#accessCode','#accessCommand','#trustCommand','#accessQr') if pg.locator(x).is_visible()]
        pg.screenshot(path=OUT/(name+'.png'), animations='disabled', full_page=True, mask=mask, mask_color='#dee3ea')
    def assert_home_fits():
        assert pg.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        expect(pg.locator('#loginScreen')).to_be_hidden()
        expect(pg.locator('#view-overview')).to_be_visible()
        expect(pg.locator('#quickStart')).to_be_visible()
        expect(pg.locator('#quickStart .button.primary:visible')).to_have_count(1)
        cta = pg.locator('#quickStart .button.primary:visible')
        assert cta.evaluate("""element => {
            const {top,bottom,left,right} = element.getBoundingClientRect();
            return top >= 0 && bottom <= window.innerHeight && left >= 0 && right <= window.innerWidth;
        }"""), 'the next action is out of view on entry'
        expect(pg.locator('#accessCode')).to_be_hidden()
        expect(pg.locator('#accessCommand')).to_be_hidden()

    def sent(path):
        return lambda r: '/api/v1'+path in r.url
    def ready():
        expect(pg.locator('body')).to_have_attribute('data-console-state','ready',timeout=12000)
    def open_view(view, path):
        with pg.expect_response(sent(path), timeout=10000) as res:
            pg.locator(f'#side [data-view="{view}"]').click()
        assert res.value.status == 200, f'{view} API status {res.value.status}'
        expect(pg.locator('#view-'+view)).to_be_visible()
    def login(pw, seed):
        if int(time.time())%30 >= 27: time.sleep(3.2)
        pg.locator('#loginUsername').fill('admin')
        pg.locator('#loginPassword').fill(pw)
        pg.locator('#loginTotp').fill(totp(seed))
        with pg.expect_response(sent('/auth/login'),timeout=10000) as res:
            pg.locator('#loginForm button[type=submit]').click()
        assert res.value.status in (200,204), 'test login was not accepted'
        ready()

    with pg.expect_response(sent('/auth/first-run'),timeout=15000) as first:
        pg.goto(base,wait_until='domcontentloaded')
    assert first.value.status==204 and not first.value.body()
    ready()
    mark_url = '/assets/hufu-mark.svg'
    expect(pg.locator('link[rel="icon"]')).to_have_attribute('href', mark_url)
    brand = pg.locator('header img.brand-mark')
    expect(brand).to_be_visible()
    expect(brand).to_have_js_property('naturalWidth', 100)
    assert pg.evaluate("""async path => {
        const response = await fetch(path);
        return response.ok && response.headers.get('content-type')?.startsWith('image/svg+xml');
    }""", mark_url)
    expect(pg.locator('#homePrimary')).to_have_attribute('data-home-action', 'security')
    expect(pg.locator('#quickStartTitle')).to_have_text('先保存管理员登录密钥')
    expect(pg.locator('#loginScreen')).to_be_hidden()
    expect(pg.locator('#toast')).to_be_hidden()
    assert_home_fits()
    shot('01-first-run-home')
    print('PASS fresh local data: no terminal bootstrap; first open creates the account and enters the console',flush=True)

    pg.locator('#homePrimary').click()
    expect(pg.locator('#settings-security')).to_be_visible()
    expect(pg.locator('#revealCredentials')).to_have_text('查看初始密钥')
    extras = pg.locator('#settings-security details.settings-extra')
    expect(extras).to_have_count(2)
    expect(pg.locator('#settings-security details.settings-extra[open]')).to_have_count(0)
    summary = extras.first.locator('summary')
    summary.focus()
    pg.keyboard.press('Enter')
    expect(pg.locator('#settings-security details.settings-extra[open]')).to_have_count(1)
    pg.keyboard.press('Enter')
    expect(pg.locator('#settings-security details.settings-extra[open]')).to_have_count(0)
    shot('02b-save-initial-login-key')
    with pg.expect_response(sent('/auth/password/reveal')) as reveal:
        pg.locator('#revealCredentials').click()
    assert reveal.value.status==200
    expect(pg.locator('#credentialPanel')).to_be_visible()
    original = pg.locator('#credentialPassword').inner_text()
    seed = pg.locator('#credentialTotp').inner_text()
    assert len(original)>=16 and re.fullmatch('[A-Z2-7]{20,}',seed)
    # Never save a screenshot while generated login material is visible.
    pg.locator('#savedCredentials').click()
    expect(pg.locator('#credentialPanel')).to_be_hidden()
    expect(pg.locator('#credentialPassword')).to_have_text('—')
    expect(pg.locator('#homePrimary')).to_have_attribute('data-home-action', 'connection')
    expect(pg.locator('#quickStartTitle')).to_have_text('连接第一台设备')
    pg.locator('#homePrimary').click()
    expect(pg.locator('#connectionSummary')).to_be_focused()
    assert pg.locator('#connectionDetails').get_attribute('open') is not None
    expect(pg.locator('#accessCode')).not_to_have_text('未提供')
    shot('02-first-time-cli')
    pg.locator('#logoutButton').click()
    expect(pg.locator('#loginScreen')).to_be_visible()
    expect(pg.locator('#appMain')).to_be_hidden()
    expect(pg.locator('#loginScreen img.login-mark')).to_be_visible()
    expect(pg.locator('#loginScreen img.login-mark')).to_have_js_property('naturalWidth', 100)
    shot('03-login')
    login(original,seed)
    print('PASS random credentials reveal is explicit; the generated key and TOTP log in normally',flush=True)

    open_view('settings','/settings')
    pg.locator('#newAdminPassword').fill(new:=secrets.token_urlsafe(32))
    pg.locator('#adminAuthForm button[type=submit]').click()
    expect(pg.locator('#modal')).to_be_visible()
    shot('09b-change-login-key')
    pg.locator('#modalBody input[name="admin_password"]').fill(original)
    with pg.expect_response(lambda r: sent('/settings/auth')(r) and r.request.method=='PUT') as changed:
        pg.locator('#modalSubmit').click()
    assert changed.value.status==204
    expect(pg.locator('#loginScreen')).to_be_visible(timeout=7000)
    login(new,seed)
    expect(pg.locator('#toast')).to_be_hidden(timeout=7000)
    print('PASS normal re-verification changes the key; login works with the replacement',flush=True)

    open_view('overview','/overview')
    pg.reload(wait_until='domcontentloaded')
    ready()
    expect(pg.locator('#homePrimary')).to_have_attribute('data-home-action', 'connection')
    expect(pg.locator('#quickStartTitle')).to_have_text('连接第一台设备')
    assert_home_fits()
    shot('04-overview')
    pg.locator('#homePrimary').click()
    expect(pg.locator('#connectionSummary')).to_be_focused()
    expect(pg.locator('#accessCode')).to_be_visible()
    pg.locator('#homeDetails > summary').click()
    expect(pg.locator('#accessCode')).to_be_hidden()
    open_view('devices','/devices'); shot('05-devices')
    open_view('providers','/providers'); expect(pg.locator('#providersPanel')).to_be_visible()
    shot('06-platforms')
    pg.locator('#policiesTab').click(); expect(pg.locator('#policiesPanel')).to_be_visible()
    shot('07-permissions')
    open_view('audit','/audit?'); shot('08-activity')
    open_view('settings','/settings')
    for idx,tab in enumerate(('security','network','appearance','about'),9):
        pg.locator(f'[data-setting="{tab}"]').click()
        expect(pg.locator('#settings-'+tab)).to_be_visible()
        shot(f'{idx:02}-settings-{tab}')
    pg.locator('#settings-tab-security').focus()
    pg.keyboard.press('ArrowRight')
    expect(pg.locator('#settings-tab-network')).to_be_focused()
    expect(pg.locator('#settings-network')).to_be_visible()
    pg.keyboard.press('End')
    expect(pg.locator('#settings-tab-about')).to_be_focused()
    expect(pg.locator('#settings-about')).to_be_visible()

    for width in (390, 320):
        pg.set_viewport_size({'width':width,'height':844})
        pg.locator('#mobileTabs [data-view="overview"]').click()
        pg.evaluate('window.scrollTo(0, 0)')
        assert_home_fits()
        if width == 390:
            shot('13-mobile-home')
        for view in ('devices', 'providers', 'audit', 'settings'):
            pg.locator(f'#mobileTabs [data-view="{view}"]').click()
            active = pg.locator(f'#view-{view}')
            expect(active).to_be_visible()
            assert active.evaluate('el => el.scrollWidth <= el.clientWidth + 1'), (width, view)
            assert active.bounding_box()['y'] + active.bounding_box()['height'] <= pg.locator('#mobileTabs').bounding_box()['y'] + 1, (width, view)
            if width == 390:
                shot(f'mobile-light-{view}')
    pg.set_viewport_size({'width':390,'height':844})
    pg.locator('#settings-tab-appearance').click()
    pg.locator('[data-theme-choice="dark"]').click()
    expect(pg.locator('html')).to_have_attribute('data-theme', 'dark')
    for view in ('overview', 'devices', 'providers', 'audit', 'settings'):
        pg.locator(f'#mobileTabs [data-view="{view}"]').click()
        expect(pg.locator(f'#view-{view}')).to_be_visible()
        shot(f'mobile-dark-{view}')
    ctx.close()
    print('PASS all five main views, visible settings/permissions tabs, and mobile homepage captured',flush=True)

with tempfile.TemporaryDirectory(prefix='hufu-front-') as work:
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
                capture(b,base)
                b.close()
        finally:
            proc.terminate()
            proc.wait(timeout=8)
