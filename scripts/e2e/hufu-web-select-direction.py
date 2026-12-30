#!/usr/bin/env python3
"""Isolated native customizable select direction regression (Edge/Chromium + websocket-client)."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.request

import websocket

ROOT = Path(__file__).resolve().parents[2]
browser = os.environ.get("HUFU_BROWSER") or shutil.which("chromium") or shutil.which("google-chrome")
if not browser and os.name == "nt":
    browser = str(Path(os.environ["ProgramFiles(x86)"]) / "Microsoft/Edge/Application/msedge.exe")
assert browser and Path(browser).exists(), "Set HUFU_BROWSER to Chromium/Edge executable."
css = (ROOT / "web/assets/select-motion.css").read_text("utf-8")
js = (ROOT / "web/assets/select-motion.js").read_text("utf-8-sig")

with tempfile.TemporaryDirectory(prefix="hufu-picker-direction-") as tmp:
    d = Path(tmp)
    p = d / "test.html"
    p.write_text("<style>" + css + """
    :root{--motion-fade-in:500ms;--motion-fade-out:500ms;--card:white;--fg:black;--line:#333;--pill:#ddd}
    select{position:fixed;left:50px;width:200px;top:50px}option{height:40px}
    </style><select id=a><option>A</option><option>B</option><option>C</option><option>D</option></select>
    <script>""" + js + """</script><script>
    window.frameslog=[];
    function sample(){
      const s=document.querySelector('select');
      if(s.matches(':open')){
        const p=getComputedStyle(s,'::picker(select)');
        frameslog.push([s.dataset.pickerDirection,p.transformOrigin,p.transform,
          s.options[0].getBoundingClientRect().top,s.options[3].getBoundingClientRect().bottom]);
      }
      requestAnimationFrame(sample);
    }
    requestAnimationFrame(sample);
    </script>""", encoding="utf-8")
    proc = subprocess.Popen([browser, "--headless=new", "--disable-gpu", "--no-first-run",
                             "--remote-debugging-port=0", "--remote-allow-origins=*",
                             "--user-data-dir=" + str(d / "profile"), "--window-size=900,700",
                             p.as_uri()], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ws = None
    try:
        for _ in range(100):
            q = d / "profile/DevToolsActivePort"
            if q.exists():
                break
            time.sleep(.1)
        port = q.read_text().splitlines()[0]
        page = None
        for _ in range(100):
            pages = json.load(urllib.request.urlopen("http://127.0.0.1:" + port + "/json/list"))
            page = next((z for z in pages if z.get("url") == p.as_uri()), None)
            if page:
                break
            time.sleep(.1)
        assert page, "Fixture did not open."
        ws = websocket.create_connection(page["webSocketDebuggerUrl"], timeout=10)
        request_id = 0

        def c(method, params=None):
            global request_id
            request_id += 1
            ws.send(json.dumps(dict(id=request_id, method=method, params=params or {})))
            while True:
                response = json.loads(ws.recv())
                if response.get("id") == request_id:
                    assert "error" not in response, response
                    return response

        def j(expr):
            result = c("Runtime.evaluate", dict(expression=expr, returnByValue=True))["result"]
            assert "exceptionDetails" not in result, result
            return result["result"].get("value")

        def key(k, code, v, mod=0):
            for kind in ["rawKeyDown", "keyUp"]:
                c("Input.dispatchKeyEvent", dict(type=kind, key=k, code=code,
                                                 windowsVirtualKeyCode=v, modifiers=mod))

        def metrics():
            return json.loads(j("""JSON.stringify((()=>{
              const s=a,p=getComputedStyle(s,'::picker(select)');
              return {open:s.matches(':open'),direction:s.dataset.pickerDirection,
                anchor:s.getBoundingClientRect(),rect:s.options[0].getBoundingClientRect(),
                last:s.options[3].getBoundingClientRect(),height:p.height,area:p.positionArea,
                transform:p.transform,origin:p.transformOrigin,transition:p.transitionDuration}
            })())"""))

        # Deliberately move the SAME select to catch a retained direction from
        # the previous open. Use both mouse and native Alt+Down.
        for direction, keyboard in [('down', False), ('up', False), ('down', True)]:
            top, bottom = ('50px', 'auto') if direction == 'down' else ('auto', '40px')
            j(f"frameslog=[];a.style.top='{top}';a.style.bottom='{bottom}';")
            r = metrics()["anchor"]
            if keyboard:
                j("a.focus()")
                key("ArrowDown", "ArrowDown", 40, 1)
            else:
                for event in ["mousePressed", "mouseReleased"]:
                    c("Input.dispatchMouseEvent", dict(type=event, x=r["x"]+15, y=r["y"]+10,
                                                        button="left", clickCount=1))
            time.sleep(.06)
            opened = metrics()
            first = json.loads(j("JSON.stringify(frameslog.slice(0,3))"))
            assert opened["open"] and opened["direction"] == direction, opened
            assert first and first[0][0] == direction, first
            oy = float(opened["origin"].split()[1][:-2])
            height = float(opened["height"][:-2])
            assert abs(oy - (height if direction == "up" else 0)) <= 1, opened
            assert first[0][1] == opened["origin"], first
            if direction == "up":
                assert abs(opened["last"]["bottom"] - r["top"]) < 5, opened
            else:
                assert abs(opened["rect"]["top"] - r["bottom"]) < 5, opened
            time.sleep(.55)
            key("Escape", "Escape", 27)
            time.sleep(.06)
            closed = metrics()
            assert not closed["open"] and closed["direction"] == direction, closed
            assert closed["origin"] == opened["origin"], closed
            print(direction, "keyboard" if keyboard else "mouse", "first frame and close PASS", flush=True)
            time.sleep(.55)
        j("document.documentElement.dataset.motion='reduced';a.focus()")
        key("ArrowDown", "ArrowDown", 40, 1)
        time.sleep(.06)
        reduced=metrics()
        assert reduced["open"] and reduced["transition"] == "0s", reduced
        assert reduced["transform"] == "matrix(1, 0, 0, 1, 0, 0)", reduced
        print("reduced motion open scale=1 PASS", flush=True)
    finally:
        if ws:
            ws.close()
        proc.terminate()
        proc.wait(timeout=10)
