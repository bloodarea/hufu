#!/usr/bin/env python3
"""Test administrator login policy through production hufud + local Chromium."""
import base64
import hashlib
import hmac
import importlib.util
import struct
import time
from pathlib import Path
from playwright.sync_api import expect

spec = importlib.util.spec_from_file_location(
    "hufu_motion", Path(__file__).with_name("hufu-web-motion.py")
)
motion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(motion)

def temporary_code(seed):
    key = base64.b32decode(seed + '=' * (-len(seed) % 8))
    mac = hmac.new(key, struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest()
    off = mac[-1] & 15
    return f'{(int.from_bytes(mac[off:off + 4], "big") & 0x7fffffff) % 1000000:06d}'

def exercise(browser, base):
    with browser.new_context(viewport={"width":1280,"height":900}, reduced_motion="reduce") as ctx:
        ctx.route('**/*', lambda r: r.continue_() if r.request.url.startswith(base+'/') else r.abort())
        p = ctx.new_page()
        status = p.locator('body')
        login = p.locator('#loginForm button[type=submit]')
        login_code = p.locator('#loginTotp')
        manage = p.locator('#manageTotp')
        password = p.locator('#loginPassword')
        p.goto(base+'/#settings')
        expect(status).to_have_attribute('data-console-state','ready')
        expect(manage).to_have_text('开启二步验证')
        p.locator('#revealCredentials').click()
        expect(p.locator('#credentialPanel')).to_be_visible()
        initial = p.locator('#credentialPassword').text_content()
        assert initial and len(initial) >= 24
        p.locator('#hideCredentials').click()
        motion.shot(p,'虎符-二步验证默认关闭')
        p.locator('#logoutButton').click()
        expect(status).to_have_attribute('data-console-state','login')
        expect(login_code).to_be_hidden()
        motion.shot(p,'虎符-登录默认不用动态码')
        p.locator('#loginUsername').fill('admin')
        password.fill(initial)
        login.click()
        expect(status).to_have_attribute('data-console-state','ready')
        expect(manage).to_have_text('开启二步验证')
        manage.click()
        expect(p.locator('#modalTitle')).to_have_text('开启二步验证')
        p.get_by_role('button',name='显示设置密钥').click()
        p.locator('#modal [name=admin_password]').fill(initial)
        p.get_by_role('button',name='显示设置密钥').click()
        seed_locator = p.locator('#modal .credential-value code')
        expect(seed_locator).to_be_visible()
        seed = seed_locator.text_content()
        assert seed and len(seed) == 32
        # Never publish the seed shown by the test service.
        p.screenshot(path=str(Path(motion.SHOTS)/'虎符-设置二步验证.png'),mask=[seed_locator]) if motion.SHOTS else None
        p.locator('#modal [name=totp_code]').fill(temporary_code(seed))
        p.locator('#modalSubmit').click()
        expect(status).to_have_attribute('data-console-state','login')
        expect(p.locator('#loginMessage')).to_have_text('二步验证已开启，请重新登录。')
        password.fill(initial)
        login.click()
        expect(login_code).to_be_visible()
        expect(status).to_have_attribute('data-console-state','login')
        # Do not record the password field or the code in evidence.
        p.screenshot(path=str(Path(motion.SHOTS)/'虎符-启用后才需要动态码.png'),mask=[password]) if motion.SHOTS else None
        good = temporary_code(seed)
        bad = str((int(good)+1)%1000000).zfill(6)
        login_code.fill(bad)
        login.click()
        expect(p.locator('#loginMessage')).to_contain_text('核对最新动态码')
        expect(status).to_have_attribute('data-console-state','login')
        login_code.fill(temporary_code(seed))
        login.click()
        expect(status).to_have_attribute('data-console-state','ready')
        expect(manage).to_have_text('关闭二步验证')
        manage.click()
        p.locator('#modal [name=totp_code]').fill(temporary_code(seed))
        p.locator('#modalSubmit').click()
        p.locator('#modal [name=admin_password]').fill(initial)
        p.locator('#modalSubmit').click()
        expect(status).to_have_attribute('data-console-state','login')
        expect(login_code).to_be_hidden()
        expect(p.locator('#loginMessage')).to_have_text('二步验证已关闭，请用管理员登录密钥重新登录。')
        password.fill(initial)
        login.click()
        expect(status).to_have_attribute('data-console-state','ready')
        expect(manage).to_have_text('开启二步验证')
    print('PASS: fresh default off; actual login with password only; enable, deny missing/wrong code, accept valid code; disable and log in with password only.',flush=True)

motion.exercise = exercise
if __name__ == '__main__':
    motion.main()
