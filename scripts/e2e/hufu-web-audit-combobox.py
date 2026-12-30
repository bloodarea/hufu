#!/usr/bin/env python3
"""Verify the live audit result selector in Chromium, including its native picker."""
import importlib.util
import os
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from playwright.sync_api import expect

path=Path(__file__).with_name('hufu-web-motion.py')
spec=importlib.util.spec_from_file_location('hufu_motion',path)
motion=importlib.util.module_from_spec(spec)
spec.loader.exec_module(motion)

def exercise(browser, base):
    boot=browser.new_context()
    def local(route):
        if route.request.url.startswith(base+'/'): route.continue_()
        else: route.abort()
    try:
        boot.route('**/*',local)
        p=boot.new_page()
        p.goto(base,wait_until='domcontentloaded',timeout=45000)
        expect(p.locator('body')).to_have_attribute('data-console-state','ready',timeout=45000)
        state=boot.storage_state()
    finally:
        boot.close()
    for theme,width in [('light',1280),('dark',1280),('light',390),('dark',320)]:
        context=browser.new_context(storage_state=state,viewport={'width':width,'height':820},
                                    color_scheme=theme,reduced_motion='reduce')
        try:
            context.route('**/*',local)
            page=context.new_page()
            page.goto(base+'/#audit',wait_until='domcontentloaded',timeout=45000)
            expect(page.locator('body')).to_have_attribute('data-console-state','ready',timeout=45000)
            c=page.get_by_role('combobox',name='按结果查看')
            label=page.locator('.audit-result-field > span')
            expect(c).to_be_visible()
            l,s=label.bounding_box(),c.bounding_box()
            assert abs(l['y']+l['height']/2-s['y']-s['height']/2)<=1,(l,s)
            assert l['x']+l['width']<s['x']<=width and s['x']+s['width']<=width+1,(l,s,width)
            assert s['height']>=(44 if width<=760 else 40),s
            metrics=c.evaluate("""s => { const c=getComputedStyle(s);
              const t=getComputedStyle(document.documentElement);
              return {align:c.alignItems,display:c.display,ap:c.appearance,
                  radius:c.borderRadius,fg:c.color, bg:c.backgroundColor,
                  labelCenter:c.textAlign, native:CSS.supports('appearance','base-select')};
            }""")
            assert metrics['ap']=='base-select' and metrics['align']=='center' and metrics['radius']=='9px',metrics
            expect(c).to_have_value('')
            motion.shot(page,f'访问记录-筛选框-{theme}-{width}')
            c.click()
            expect(c).to_have_js_property('selectedIndex',0)
            expect(c).to_have_attribute('id','auditDecision')
            page.wait_for_function("document.querySelector('#auditDecision').matches(':open')")
            menu=c.evaluate("""s=>{
              const p=getComputedStyle(s,'::picker(select)'), sc=getComputedStyle(s.firstElementChild);
              const o=[...s.options].map(n=>{ const r=n.getBoundingClientRect();
                return {top:r.top,left:r.left,right:r.right,bottom:r.bottom,height:r.height};
              });
              return {appearance:p.appearance,radius:p.borderRadius,align:sc.alignItems,justify:sc.justifyContent,
                      checked:sc.backgroundColor,hover:getComputedStyle(s).color,
                      rightMark:getComputedStyle(s.firstElementChild,'::checkmark').order,rows:o};
            }""")
            assert menu['appearance']=='base-select' and menu['radius']=='10px',menu
            assert menu['align']=='center' and menu['justify'] in {'flex-start','start','flow-start'} and menu['rightMark']=='1',menu
            for row in menu['rows']:
                assert row['left']>=0 and row['right']<=width+1 and row['height']>=38 and row['bottom']<=820,menu
            page.mouse.move(12,12)
            motion.shot(page,f'访问记录-展开菜单-{theme}-{width}')
            with page.expect_response(lambda r: urlparse(r.url).path=='/api/v1/audit' and
                                       parse_qs(urlparse(r.url).query).get('decision')==['DENY'], timeout=12000) as res:
                page.keyboard.press('Home')
                page.keyboard.press('ArrowDown')
                page.keyboard.press('ArrowDown')
                page.keyboard.press('Enter')
            assert res.value.ok
            expect(c).to_have_value('DENY')
            expect(c).to_be_focused()
            c.click()
            page.keyboard.press('Escape')
            page.wait_for_function("!document.querySelector('#auditDecision').matches(':open')")
            expect(c).to_have_value('DENY')
            print(f'{theme} {width}px: centered label and picker, left-aligned rows, keyboard filters and Esc pass',flush=True)
        finally:
            context.close()
motion.exercise=exercise
if __name__=='__main__': motion.main()
