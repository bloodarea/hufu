#!/usr/bin/env python3
"""Actual Chromium navigation state: darkened fill, no left stripe, keyboard focus."""
import importlib.util
from pathlib import Path
from playwright.sync_api import expect

module=importlib.util.spec_from_file_location('hufu_motion',Path(__file__).with_name('hufu-web-motion.py'))
motion=importlib.util.module_from_spec(module)
module.loader.exec_module(motion)

def exercise(browser, base):
    for theme,width in [('light',1280),('dark',1280),('light',390),('dark',390)]:
        ctx=browser.new_context(viewport={'width':width,'height':840},color_scheme=theme,reduced_motion='reduce')
        ctx.route('**/*',lambda route: route.continue_() if route.request.url.startswith(base+'/') else route.abort())
        try:
            page=ctx.new_page()
            page.goto(base,wait_until='domcontentloaded',timeout=45000)
            expect(page.locator('body')).to_have_attribute('data-console-state','ready',timeout=45000)
            # Exercise all four outfits on the same initialized local instance.
            selector='#side' if width>760 else '#mobileTabs'
            nav=page.locator(selector)
            target=nav.locator('[data-view=providers]')
            target.click()
            expect(target).to_have_attribute('aria-current','page')
            expect(page.locator('#view-providers')).to_be_visible()
            alt=nav.locator('[data-view=devices]')
            assert alt.get_attribute('aria-current') is None
            alt.hover()
            colors=nav.evaluate("""n => {
              const a=getComputedStyle(n.querySelector('[data-view=providers]'));
              const b=getComputedStyle(n.querySelector('[data-view=devices]'));
              return {selected:a.backgroundColor,hover:b.backgroundColor,shadow:a.boxShadow,
                      border:a.borderLeftWidth, color:a.color, font: Number(a.fontWeight)};
            }""")
            assert colors['selected'] not in ('rgba(0, 0, 0, 0)',colors['hover']),colors
            assert colors['shadow']=='none' and colors['border']=='0px',colors
            assert colors['font']>=600,colors
            page.mouse.move(125,24)
            motion.shot(page,f'虎符-无侧边条选中态-{theme}-{width}')
            target.press('Tab')
            assert page.evaluate("""() => {
             const n=document.activeElement, s=getComputedStyle(n);
             return n.matches(':focus-visible') && s.outlineStyle !== 'none';
            }""")
            alt.click()
            expect(alt).to_have_attribute('aria-current','page')
            assert target.get_attribute('aria-current') is None
            print(theme,width,colors,flush=True)
        finally:
            ctx.close()

# One browser context provisions the administrator. Reuse verified admin
# session between theme/viewport cases without entering or exposing secrets.
def with_session(browser,base):
    initial=browser.new_context()
    try:
        initial.route('**/*',lambda route: route.continue_() if route.request.url.startswith(base+'/') else route.abort())
        page=initial.new_page()
        page.goto(base,wait_until='domcontentloaded',timeout=45000)
        expect(page.locator('body')).to_have_attribute('data-console-state','ready',timeout=45000)
        state=initial.storage_state()
    finally:
        initial.close()
    class SessionBrowser:
        def new_context(self,**kw): return browser.new_context(storage_state=state,**kw)
    exercise(SessionBrowser(),base)
motion.exercise=with_session
if __name__=='__main__': motion.main()
