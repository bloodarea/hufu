#!/usr/bin/env python3
"""Regression: low-integrity install whose Explorer icon is rejected must quit on close."""
import importlib.util, os, socket, subprocess, sys, tempfile, ctypes as C, shutil
from pathlib import Path
from ctypes import wintypes as W
spec=importlib.util.spec_from_file_location('tray_regression',Path(__file__).with_name('windows-native-tray.py'))
t=importlib.util.module_from_spec(spec);spec.loader.exec_module(t)
u=t.u
def main_hwnd(pid):
    found=[]
    @t.enumproc
    def visit(w,_):
        p=W.DWORD();u.GetWindowThreadProcessId(w,C.byref(p))
        if p.value==pid:
            cls=C.create_unicode_buffer(256);title=C.create_unicode_buffer(256)
            u.GetClassNameW(w,cls,256);u.GetWindowTextW(w,title,256)
            if cls.value=='HufuDesktopWindow' and title.value.startswith('Hufu'):
                found.append(w)
        return True
    u.EnumWindows(visit,0)
    return found[0] if found else None
def main():
    assert len(sys.argv)==3,'usage: windows-native-tray-fallback.py package-directory work-directory'
    package=Path(sys.argv[1]).resolve(); parent=Path(sys.argv[2]).resolve()
    assert package.is_dir() and parent.is_dir()
    work=Path(tempfile.mkdtemp(prefix='hufu-tray-fallback-',dir=parent))
    a,b=t.free_port(),t.free_port()
    while a==b:b=t.free_port()
    env={k:v for k,v in os.environ.items() if not k.startswith('HUFU_')}
    env.update(HUFU_DESKTOP_BACKGROUND='1',HUFU_DATA_DIR=str(work/'data'),HUFU_ADMIN_ADDR=f'127.0.0.1:{a}',HUFU_TUNNEL_ADDR=f'127.0.0.1:{b}')
    p=subprocess.Popen([str(package/'hufud-desktop.exe')],cwd=package,env=env,creationflags=subprocess.CREATE_NO_WINDOW,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    try:
        tray=t.wait(lambda:t.tray(p.pid),30)
        def ready():
            state=t.message(tray,0x8000+74)
            return state if state is not None and (state&2) else None
        state=t.wait(ready,45)
        print('native tray state:',state,flush=True)
        assert not (state&1),'This regression needs a location where Explorer rejects the tray.'
        ident=t.Ident();ident.cbSize=C.sizeof(ident);ident.hWnd=tray;ident.uID=1
        rect=W.RECT();assert t.s.Shell_NotifyIconGetRect(C.byref(ident),C.byref(rect))!=0
        h=t.wait(lambda:main_hwnd(p.pid),20)
        u.PostMessageW.argtypes=[W.HWND,W.UINT,W.WPARAM,W.LPARAM]
        assert u.PostMessageW(h,0x0010,0,0) # actual Win32 window close
        p.wait(timeout=25)
        output=p.stdout.read().decode('utf-8','replace')
        assert p.returncode==0,(p.returncode,output)
        for port in (a,b):
            with socket.socket() as sock:sock.bind(('127.0.0.1',port))
        print('PASS Explorer refused tray; real window close gracefully stopped process and released both ports',flush=True)
    finally:
        if p.poll() is None:p.terminate();p.wait(timeout=10)
        assert work.resolve().is_relative_to(parent)
        shutil.rmtree(work,ignore_errors=True)
if __name__=='__main__':main()
