#!/usr/bin/env python3
"""Real-browser acceptance of shared Hufu motion and safe, nonblocking toasts."""
import base64
import hashlib
import os
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get('HUFU_WEB_BINARY', ROOT/'dist/web/hufud')).resolve()
BROWSER = os.environ.get('HUFU_CHROMIUM')
SHOTS = os.environ.get('HUFU_SCREENSHOTS')

def watch(page, selector):
    page.evaluate("""selector => {
        const surface = document.querySelector(selector);
        window.motionProbe?.abort();
        window.motionProbe = new AbortController();
        window.motionEvents = [];
        for (const kind of ['transitionrun', 'transitionend']) {
            surface.addEventListener(kind, e => {
                if (e.target === surface && e.propertyName === 'opacity') {
                    window.motionEvents.push({kind, ms: Math.round(e.elapsedTime * 1000), pseudo:e.pseudoElement});
                }
            }, { signal: window.motionProbe.signal });
        }
    }""", selector)

def sample(page, trigger, *selectors, duration=300):
    """Sample real style/geometry frames while an existing UI control acts."""
    return page.evaluate("""async ({trigger, selectors, duration}) => {
        const elements = selectors.map(s => document.querySelector(s));
        const state = el => {
            const css = getComputedStyle(el);
            const matrix = css.transform === 'none' ? new DOMMatrix() : new DOMMatrix(css.transform);
            const extraX = css.translate === 'none' ? 0 : parseFloat(css.translate);
            const scale = css.scale === 'none' ? 1 : parseFloat(css.scale);
            const box = el.getBoundingClientRect();
            const contents = el.matches('details') ? getComputedStyle(el, '::details-content') : null;
            return { x: matrix.m41 + extraX, scale: matrix.a * scale,
                     opacity: Number(css.opacity), width: box.width, height: box.height,
                     details: contents ? parseFloat(contents.blockSize) : null,
                     detailsInteractive: contents?.interactivity ?? null,
                     pointer: css.pointerEvents, display: css.display, inert: el.inert,
                     hidden: el.hidden };
        };
        const before = elements.map(state);
        const action = document.querySelector(trigger);
        action.focus({preventScroll:true});
        action.click();
        const immediate = elements.map(state);
        const focus = document.activeElement?.getAttribute('data-platform-choice');
        const hasCredential = Boolean(document.querySelector('#modalBody [name="credential"]'));
        const samples = [];
        const started = performance.now();
        do {
            await new Promise(requestAnimationFrame);
            samples.push(elements.map(state));
        } while (performance.now() - started < duration ||
                 performance.now() - started < 1500 && elements.some(el =>
                   el.getAnimations().some(animation => animation.playState === 'running')));
        return {before, immediate, focus, hasCredential, samples, after:elements.map(state)};
    }""", {'trigger': trigger, 'selectors': selectors, 'duration': duration})

def column(result, index):
    return [states[index] for states in result['samples']]

def page_motion(page, trigger, old, new, forward, *, reduced=False):
    result = sample(page, trigger, old, new)
    outgoing, incoming = column(result, 0), column(result, 1)
    sign = 1 if forward else -1
    assert result['immediate'][0]['inert'] and result['immediate'][0]['hidden'], result['immediate']
    assert not result['immediate'][1]['inert'] and not result['immediate'][1]['hidden'], result['immediate']
    assert result['after'][0]['display'] == 'none' and abs(result['after'][1]['x']) < .5, result['after']
    if not reduced:
        assert any(-sign * x['x'] > 2 and x['width'] > 0 for x in outgoing), outgoing
        assert any(sign * x['x'] > 2 and x['width'] > 0 for x in incoming), incoming
    else:
        assert all(abs(x['x']) < .5 for x in incoming), incoming
        assert all(x['display'] == 'none' for x in outgoing), outgoing

def disclosure_motion(page, selector, *, reduced=False):
    opened = sample(page, selector+' > summary', selector)
    closed = sample(page, selector+' > summary', selector)
    assert closed['immediate'][0]['detailsInteractive'] == 'inert', closed['immediate']
    resting = opened['after'][0]['details']
    initial = opened['before'][0]['details']
    assert resting > 4 and (initial is None or initial < .5), opened
    if not reduced:
        assert any(1 < x['details'] < resting-1 for x in column(opened, 0) if x['details'] is not None), opened
        assert any(1 < x['details'] < resting-1 for x in column(closed, 0) if x['details'] is not None), closed
    else:
        assert all(x['details'] is None or abs(x['details'] - resting) < 1 for x in column(opened, 0)), opened
        assert all(x['details'] is None or x['details'] < .5 for x in column(closed, 0)), closed
    assert closed['after'][0]['details'] is None or closed['after'][0]['details'] < .5, closed

def modal_motion(page, trigger, *, reduced=False):
    result = sample(page, trigger, '#modal', '#modal .dialog')
    panel = column(result, 1)
    overlay = column(result, 0)
    assert abs(result['after'][1]['scale'] - 1) < .005 and result['after'][0]['opacity'] == 1, result['after']
    if reduced:
        assert all(abs(x['scale'] - 1) < .005 for x in panel), panel
        assert all(x['opacity'] == 1 for x in overlay), overlay
    else:
        assert any(.9 < x['scale'] < .995 for x in panel), panel
        assert any(0 < x['opacity'] < .995 for x in overlay), overlay

def shot(page, name):
    if SHOTS:
        out = Path(SHOTS)
        out.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=out/(name + '.png'), animations='disabled')

def exercise(browser, base):
    context = browser.new_context(viewport={'width':1280, 'height':900}, reduced_motion='no-preference')
    external = []
    def loopback_only(route):
        if route.request.url.startswith(base + '/'):
            route.continue_()
        else:
            external.append(route.request.url)
            route.abort()
    context.route('**/*', loopback_only)
    page = context.new_page()
    page.goto(base, wait_until='domcontentloaded')
    expect(page.locator('body')).to_have_attribute('data-console-state', 'ready')
    expect(page.locator('#view-overview')).to_be_visible()
    expect(page.locator("#view-overview")).to_have_css("opacity", "1")

    page_motion(page, '#side [data-view="providers"]', '#view-overview', '#view-providers', True)
    page_motion(page, '#side [data-view="overview"]', '#view-providers', '#view-overview', False)
    page_motion(page, '#side [data-view="providers"]', '#view-overview', '#view-providers', True)
    page_motion(page, '#policiesTab', '#providersPanel', '#policiesPanel', True)
    disclosure_motion(page, '#policiesPanel > details')
    page_motion(page, '#providersTab', '#policiesPanel', '#providersPanel', False)
    disclosure_motion(page, '#dockerChoices')
    expect(page.locator('[data-platform-choice="docker-hub"]')).to_be_hidden()

    trigger = page.locator('[data-platform-choice="npm"]')
    modal_motion(page, '[data-platform-choice="npm"]')
    expect(page.locator('#modal')).to_be_visible()
    page.locator('#providerWizardContinue').click()
    shot(page, '02-平台配置弹窗')
    token = page.locator('#modalBody [name="credential"]')
    token.fill('synthetic-not-a-secret')
    exit_motion = sample(page, '#modalClose', '#modal', '#modal .dialog')
    assert exit_motion['focus'] == 'npm' and not exit_motion['hasCredential'], exit_motion['immediate']
    assert exit_motion['immediate'][0]['inert'], exit_motion['immediate']
    assert any(.9 < x['scale'] < .995 for x in column(exit_motion, 1)), exit_motion
    assert any(0 < x['opacity'] < .995 for x in column(exit_motion, 0)), exit_motion
    expect(trigger).to_be_focused()
    expect(token).to_have_count(0)
    expect(page.locator('#modal')).to_be_hidden()
    trigger.click()
    page.locator('#providerWizardContinue').click()
    expect(token).to_have_value('')
    page.keyboard.press('Escape')
    expect(trigger).to_be_focused()
    expect(token).to_have_count(0)
    expect(page.locator('#modal')).to_be_hidden()

    page.locator('#policiesTab').click()
    trigger_toast = page.locator('#addPolicy')
    trigger_toast.click()
    notice = page.locator('#toast .toastify')
    expect(notice).to_have_text('还没有可用设备。请先到「设备」确认一台设备。')
    expect(page.locator('#toastStatus')).to_have_text('还没有可用设备。请先到「设备」确认一台设备。')
    expect(notice).to_be_visible()
    expect(trigger_toast).to_be_focused()
    notice.evaluate('el => Promise.all(el.getAnimations().map(a => a.finished.catch(() => {})))')
    toast = notice.bounding_box()
    assert toast and toast['x'] > 800 and 0 <= toast['y'] < 145, toast
    assert notice.evaluate('el => getComputedStyle(el).pointerEvents === "none"'), 'notice must not block controls'
    assert notice.evaluate("el => getComputedStyle(el).transitionDuration === '0.16s'")
    shot(page, '01-右上角提醒')
    watch(page, '#toast .toastify')
    page.wait_for_function("window.motionEvents.some(e => e.kind === 'transitionend' && e.ms === 120)", timeout=7200)
    expect(notice).to_be_hidden(timeout=1500)

    page.set_viewport_size({'width':390, 'height':844})
    trigger_toast.click()
    expect(notice).to_be_visible()
    notice.evaluate('el => Promise.all(el.getAnimations().map(a => a.finished.catch(() => {})))')
    toast = notice.bounding_box()
    assert toast and toast['x'] >= 0 and toast['x'] + toast['width'] <= 390 and toast['y'] < 160, toast
    shot(page, '03-手机版右上角提醒')

    # Check mobile motion, plus OS and Hufu reduced-motion preferences.
    page_motion(page, '#mobileTabs [data-view="overview"]', '#view-providers', '#view-overview', False)
    page_motion(page, '#mobileTabs [data-view="providers"]', '#view-overview', '#view-providers', True)
    page.locator('#providersTab').click()
    disclosure_motion(page, '#dockerChoices')
    modal_motion(page, '[data-platform-choice="npm"]')
    page.keyboard.press('Escape')
    expect(page.locator('#modal')).to_be_hidden()

    def reduced_by(preference):
        page_motion(page, '#mobileTabs [data-view="overview"]', '#view-providers', '#view-overview', False, reduced=True)
        page_motion(page, '#mobileTabs [data-view="providers"]', '#view-overview', '#view-providers', True, reduced=True)
        page.locator('#providersTab').click()
        expect(page.locator('#providersPanel')).to_be_visible()
        disclosure_motion(page, '#dockerChoices', reduced=True)
        watch(page, '#modal')
        modal_motion(page, '[data-platform-choice="npm"]', reduced=True)
        page.keyboard.press('Escape')
        expect(page.locator('#modal')).to_be_hidden()
        assert page.evaluate('window.motionEvents.length === 0'), preference
    page.emulate_media(reduced_motion='reduce')
    reduced_by('OS setting')
    page.emulate_media(reduced_motion='no-preference')
    page.locator('#mobileTabs [data-view="settings"]').click()
    page.locator('#settings-tab-appearance').click()
    page.locator('#reducedMotion').focus()
    page.keyboard.press('Space')
    expect(page.locator('#reducedMotion')).to_be_checked()
    expect(page.locator('html')).to_have_attribute('data-motion', 'reduced')
    page.locator('#mobileTabs [data-view="providers"]').click()
    reduced_by('Hufu setting')
    assert not external, 'browser attempted to fetch outside the isolated origin'
    context.close()
    print('PASS desktop/mobile page slide, expanding disclosures and scaling dialogs; immediate modal cleanup, unchanged toast, and both reduced-motion preferences', flush=True)

def main():
    with tempfile.TemporaryDirectory(prefix='hufu-motion-') as directory:
        work = Path(directory)
        with socket.socket() as one, socket.socket() as two:
            one.bind(('127.0.0.1',0))
            two.bind(('127.0.0.1',0))
            ap,tp = one.getsockname()[1], two.getsockname()[1]
        env = {k:v for k,v in os.environ.items() if not k.startswith('HUFU_')}
        env.update(HUFU_IDENTITY_FILE=str(work/'server.identity'),HUFU_IDENTITY_PASSPHRASE=secrets.token_urlsafe(48))
        with (work/'server.log').open('w') as log:
            proc = subprocess.Popen([str(BINARY),'serve','--web','--data-dir',str(work),'--admin-listen',f'127.0.0.1:{ap}','--tunnel-listen',f'127.0.0.1:{tp}'], env=env, stdout=log, stderr=log)
            try:
                for i in range(100):
                    assert proc.poll() is None, 'server exited before ready'
                    if (work/'admin-tls.pem').is_file():
                        try:
                            with socket.create_connection(('127.0.0.1',ap),timeout=.2):
                                break
                        except OSError:
                            pass
                    time.sleep(.10)
                else:
                    raise RuntimeError('local test server did not start')
                public = subprocess.check_output(['openssl','x509','-in',str(work/'admin-tls.pem'),'-pubkey','-noout'])
                der = subprocess.check_output(['openssl','pkey','-pubin','-outform','DER'],input=public)
                pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
                with sync_playwright() as p:
                    browser = p.chromium.launch(**({'executable_path': BROWSER} if BROWSER else {}), headless=True,
                        args=['--no-proxy-server','--ignore-certificate-errors-spki-list='+pin])
                    exercise(browser, f'https://127.0.0.1:{ap}')
                    browser.close()
            finally:
                proc.terminate()
                proc.wait(timeout=8)

if __name__ == '__main__':
    main()
