#!/usr/bin/env python3
"""Check CLI pairing and trust details stay distinct on the real Web console."""
import importlib.util
from pathlib import Path
from playwright.sync_api import expect

module = importlib.util.spec_from_file_location('motion_runner', Path(__file__).with_name('hufu-web-motion.py'))
motion = importlib.util.module_from_spec(module)
module.loader.exec_module(motion)

def exercise(browser, base):
    ctx = browser.new_context(viewport={'width':1280, 'height':880},reduced_motion='reduce')
    ctx.route('**/*', lambda route: route.continue_() if route.request.url.startswith(base + '/') else route.abort())
    try:
        page = ctx.new_page()
        page.goto(base, wait_until='domcontentloaded', timeout=45000)
        expect(page.locator('body')).to_have_attribute('data-console-state','ready',timeout=45000)
        home = page.locator('#homeDetails')
        if not home.evaluate('e=>e.open'):
            home.locator('> summary').click()
        page.locator('#connectionSummary').click()
        expect(page.locator('#connectionDetails')).to_contain_text('8 位设备审批码')
        expect(page.locator('#accessCommand')).to_be_visible()
        assert page.locator('#accessCommand').inner_text().startswith('hufu connect HU1-')
        expect(page.locator('#copyAccessCommand')).to_be_enabled()
        expect(page.locator('#gatewayPort')).to_be_hidden()
        expect(page.locator('#accessCode')).to_be_hidden()
        assert page.locator('#accessQr').get_attribute('src') is None
        for width in (1280, 320):
            page.set_viewport_size({'width':width,'height':880})
            assert page.locator('#accessCommand').evaluate("""el => {
              const r=el.getBoundingClientRect();
              return r.width>0 && r.right<=innerWidth+1 && el.scrollWidth<=el.clientWidth+1;
            }""")
        page.locator('#connectionAdvanced > summary').click()
        expect(page.locator('#gatewayPort')).to_be_visible()
        expect(page.locator('#accessCode')).to_be_visible()
        page.locator('#qrToggle').click()
        expect(page.locator('#accessQr')).to_be_visible()
        page.wait_for_function('document.querySelector("#accessQr").naturalWidth > 0')
        page.locator('#connectionAdvanced > summary').click()
        expect(page.locator('#accessQr')).to_be_hidden()
        assert page.locator('#accessQr').get_attribute('src') is None
        print('PASS CLI command readable, optional diagnostics/QR collapsed and cleaned, 1280px/320px')
    finally:
        ctx.close()

motion.exercise = exercise
if __name__ == '__main__':
    motion.main()
