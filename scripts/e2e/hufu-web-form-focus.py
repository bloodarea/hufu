#!/usr/bin/env python3
"""Real headless Chromium regression of field focus in Hufu, using a disposable server.

Windows: python scripts/e2e/hufu-web-form-focus.py
Requires websocket-client and Pillow; override HUFU_CHROMIUM or HUFU_WEB_BINARY.
Snapshots loose runtime assets from source; never uses installed user data.
"""
import base64
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

import websocket
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("HUFU_WEB_BINARY", ROOT / "dist/web/hufud.exe"))
BROWSER = os.environ.get("HUFU_CHROMIUM", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")

def wait(callback, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = callback()
            if value:
                return value
        except (OSError, ValueError):
            pass
        time.sleep(.1)
    raise AssertionError("condition not reached")

def ports():
    with socket.socket() as a, socket.socket() as b, socket.socket() as c:
        for sock in (a,b,c):
            sock.bind(("127.0.0.1",0))
        return [sock.getsockname()[1] for sock in (a,b,c)]

class CDP:
    def __init__(self,url):
        self.ws = websocket.create_connection(url, suppress_origin=True, timeout=10)
        self.seq = 0
    def call(self,method,**params):
        self.seq += 1
        self.ws.send(json.dumps(dict(id=self.seq, method=method, params=params)))
        while True:
            m = json.loads(self.ws.recv())
            if m.get("id") == self.seq:
                assert "error" not in m, m
                return m["result"]
    def js(self,expr):
        r = self.call("Runtime.evaluate",expression=expr,returnByValue=True)
        assert "exceptionDetails" not in r, r
        return r["result"].get("value")
    def el(self,s):
        return "document.querySelector("+json.dumps(s)+")"
    def click(self,s):
        el = self.el(s)
        self.js(el+".scrollIntoView({block:'center',inline:'center'})")
        time.sleep(.35)
        x,y = self.js(f"""(()=>{{const r={el}.getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]}})()""")
        self.call("Input.dispatchMouseEvent",type="mousePressed",button="left",clickCount=1,x=x,y=y)
        self.call("Input.dispatchMouseEvent",type="mouseReleased",button="left",clickCount=1,x=x,y=y)
        time.sleep(.35)
    def key(self,key,modifier=0):
        code={"Tab":9,"Escape":27}[key]
        for typ in ("rawKeyDown","keyUp"):
            self.call("Input.dispatchKeyEvent",type=typ,key=key,code=key,windowsVirtualKeyCode=code,nativeVirtualKeyCode=code,modifiers=modifier)
        time.sleep(.35)
    def ring(self,s,label):
        el = self.el(s)
        d = self.js(f"""(()=>{{const e={el},r=e.getBoundingClientRect(),c=getComputedStyle(e);return {{focused:document.activeElement===e,x:r.x,y:r.y,w:r.width,h:r.height,color:c.outlineColor,width:parseFloat(c.outlineWidth),offset:parseFloat(c.outlineOffset),style:c.outlineStyle}}}})()""")
        assert d["focused"] and d["width"]>=2 and d["offset"]<=-2 and d["style"]=="solid", (label,d)
        rgb = tuple(map(int,re.findall(r"\d+",d["color"])[:3]))
        img = Image.open(io.BytesIO(base64.b64decode(self.call("Page.captureScreenshot",format="png")["data"]))).convert("RGB")
        x,y,w,h = (round(d[k]) for k in ("x","y","w","h"))
        # Verify actual painted outline, not just CSS. Use center strips on each edge
        # to avoid rounded corners and anti-aliasing.
        sides = {
            "top": [(i,j) for i in range(x+w//3,x+2*w//3) for j in range(y,y+3)],
            "bottom": [(i,j) for i in range(x+w//3,x+2*w//3) for j in range(y+h-3,y+h)],
            "left": [(i,j) for i in range(x,x+3) for j in range(y+h//3,y+2*h//3)],
            "right": [(i,j) for i in range(x+w-3,x+w) for j in range(y+h//3,y+2*h//3)],
        }
        for side,points in sides.items():
            hits = sum(all(abs(a-b)<=18 for a,b in zip(img.getpixel(p),rgb)) for p in points if 0<=p[0]<img.width and 0<=p[1]<img.height)
            assert hits>=len(points)//4,(label,side,hits,len(points),d)
        print("PASS",label,d["color"],"all four rendered edges",flush=True)

def main():
    with tempfile.TemporaryDirectory(prefix="hufu-form-focus-") as directory:
        work = Path(directory)
        a,t,c = ports()
        package = work/"web"
        package.mkdir()
        exe = package / BIN.name
        shutil.copy2(BIN,exe)
        if (BIN.parent/"runtime").is_dir():
            shutil.copytree(BIN.parent/"runtime",package/"runtime")
        shutil.copytree(ROOT/"web",package/"resources/web",ignore=shutil.ignore_patterns("*.go","*.mjs","tests"))
        env = {k:v for k,v in os.environ.items() if not k.startswith("HUFU_")}
        env.update(HUFU_IDENTITY_FILE=str(work/"identity"),HUFU_IDENTITY_PASSPHRASE=secrets.token_urlsafe(48))
        flags = getattr(subprocess,"CREATE_NO_WINDOW",0)
        with (work/"server.log").open("w") as log:
            server = subprocess.Popen([str(exe),"serve","--web","--data-dir",str(work/"data"),"--admin-listen",f"127.0.0.1:{a}","--tunnel-listen",f"127.0.0.1:{t}"],env=env,stdout=log,stderr=log,creationflags=flags)
            browser = None
            try:
                def listening():
                    with socket.create_connection(("127.0.0.1",a),timeout=.5):
                        return True
                wait(listening)
                base = f"https://127.0.0.1:{a}"
                browser = subprocess.Popen([BROWSER,"--headless=new","--disable-gpu","--no-first-run","--no-proxy-server","--disable-background-networking","--ignore-certificate-errors",f"--user-data-dir={work/'browser'}",f"--remote-debugging-port={c}","--window-size=1280,900",base],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=flags)
                targets = wait(lambda: json.load(urllib.request.urlopen(f"http://127.0.0.1:{c}/json/list",timeout=1)))
                client = CDP(next(x["webSocketDebuggerUrl"] for x in targets if x["type"]=="page"))
                client.call("Page.enable")
                wait(lambda: client.js("document.body?.dataset.consoleState==='ready'"))
                for width,height in ((1280,900),(390,844)):
                    client.call("Emulation.setDeviceMetricsOverride",width=width,height=height,deviceScaleFactor=1,mobile=False)
                    nav = "#side" if width>760 else "#mobileTabs"
                    client.click(nav+' [data-view="providers"]')
                    client.click("#providerSearch")
                    client.ring("#providerSearch",f"{width}px provider search mouse")
                    client.js("document.querySelector('#providerInventoryTitle').focus()")
                    client.key("Tab")
                    client.ring("#providerSearch",f"{width}px provider search keyboard")
                    client.click('[data-platform-choice="githubapp"]')
                    client.click("#providerWizardContinue")
                    client.click("#modalBody details > summary")
                    field = '#modalBody [name="base_url"]'
                    client.click(field)
                    client.ring(field,f"{width}px GitHub URL mouse")
                    client.click('#modalBody [name="name"]')
                    client.key("Tab")
                    client.ring(field,f"{width}px GitHub URL keyboard")
                    client.key("Escape")
                    client.click(nav+' [data-view="audit"]')
                    client.click("#auditDecision")
                    client.key("Escape")
                    client.ring("#auditDecision",f"{width}px audit select")
                client.ws.close()
            finally:
                if browser and browser.poll() is None:
                    browser.terminate()
                    browser.wait(timeout=10)
                if server.poll() is None:
                    server.terminate()
                    server.wait(timeout=10)

if __name__=="__main__":
    main()
