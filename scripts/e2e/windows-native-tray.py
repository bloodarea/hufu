#!/usr/bin/env python3
"""Verify real Win32 tray registration/menu/exit using a disposable Windows installation.

Pass the loose package directory (default dist/windows); requires an interactive
Windows session with Explorer, and does not show the WebView or touch user data.
"""
import ctypes as C
from ctypes import wintypes as W
import os, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

if os.name != 'nt':
    raise SystemExit('Windows only')
ROOT=Path(__file__).resolve().parents[2]
PACKAGE=Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'dist/windows'
u=C.WinDLL('user32',use_last_error=True)
s=C.WinDLL('shell32',use_last_error=True)
enumproc=C.WINFUNCTYPE(W.BOOL,W.HWND,W.LPARAM)
u.EnumWindows.argtypes=[enumproc,W.LPARAM]
u.GetWindowThreadProcessId.argtypes=[W.HWND,C.POINTER(W.DWORD)]
u.GetClassNameW.argtypes=[W.HWND,W.LPWSTR,C.c_int]
u.SendMessageTimeoutW.argtypes=[W.HWND,W.UINT,W.WPARAM,W.LPARAM,W.UINT,W.UINT,C.POINTER(C.c_size_t)]
u.SendMessageTimeoutW.restype=W.LPARAM
class GUID(C.Structure):
    _fields_=[('a',W.DWORD),('b',W.WORD),('c',W.WORD),('d',C.c_ubyte*8)]
class Ident(C.Structure):
    _fields_=[('cbSize',W.DWORD),('hWnd',W.HWND),('uID',W.UINT),('guidItem',GUID)]
s.Shell_NotifyIconGetRect.argtypes=[C.POINTER(Ident),C.POINTER(W.RECT)]
s.Shell_NotifyIconGetRect.restype=C.c_long

def tray(pid):
    found=[]
    @enumproc
    def visit(hwnd,_):
        p=W.DWORD();u.GetWindowThreadProcessId(hwnd,C.byref(p))
        name=C.create_unicode_buffer(256)
        if p.value==pid and u.GetClassNameW(hwnd,name,256) and name.value.startswith('HufuTray-'):
            found.append(hwnd)
        return True
    u.EnumWindows(visit,0)
    return found[0] if found else None

def message(hwnd,msg):
    result=C.c_size_t()
    ok=u.SendMessageTimeoutW(hwnd,msg,0,0,2,2000,C.byref(result))
    return result.value if ok else None

def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));return sock.getsockname()[1]

def wait(fn, seconds=45):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        value=fn()
        if value:return value
        time.sleep(.2)
    raise AssertionError('condition timed out')

def main():
    # Native portable program data is ACL-protected; keep it under the
    # unique temp location, never copy or inspect the real installation data.
    work=Path(tempfile.mkdtemp(prefix='hufu-native-tray-'))
    for name in ('hufud-desktop.exe','runtime','resources'):
        src=PACKAGE/name;dest=work/name
        if src.is_dir():shutil.copytree(src,dest)
        else:shutil.copy2(src,dest)
    admin,tunnel=free_port(),free_port()
    while admin==tunnel:tunnel=free_port()
    env={k:v for k,v in os.environ.items() if not k.startswith('HUFU_')}
    env.update(HUFU_DESKTOP_BACKGROUND='1',HUFU_DATA_DIR=str(work/'data'),
               HUFU_ADMIN_ADDR=f'127.0.0.1:{admin}',HUFU_TUNNEL_ADDR=f'127.0.0.1:{tunnel}')
    p=subprocess.Popen([str(work/'hufud-desktop.exe')],cwd=work,env=env,
                       creationflags=subprocess.CREATE_NO_WINDOW, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        hwnd=wait(lambda:tray(p.pid) if p.poll() is None else (_ for _ in ()).throw(AssertionError(f'host exited {p.returncode}')))
        print('native C++ notification HWND:',hex(hwnd),flush=True)
        def ready():
            state=message(hwnd,0x8000+74)
            return state if state is not None and (state&3)==3 else None
        state=wait(ready,60)
        assert state>>8==6, f'expected native right-click menu items, got {state>>8}'
        print('PASS native Shell_NotifyIcon added; 6 menu entries including separators',flush=True)
        ident=Ident();ident.cbSize=C.sizeof(Ident);ident.hWnd=hwnd;ident.uID=1
        rect=W.RECT();hr=s.Shell_NotifyIconGetRect(C.byref(ident),C.byref(rect))
        print('Explorer NotifyIconGetRect:',hr,(rect.left,rect.top,rect.right,rect.bottom),flush=True)
        assert hr==0, 'Explorer could not locate registered notification icon'
        for port in (admin,tunnel):
            with socket.create_connection(('127.0.0.1',port),timeout=3):pass
        assert message(hwnd,0x8000+73)==1, 'tray quit action not accepted'
        p.wait(timeout=25); output=p.stdout.read().decode('utf-8','replace'); print('exit:',p.returncode,output,flush=True)
        for port in (admin,tunnel):
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',port))
        assert p.returncode==0,(p.returncode,output)
        print('PASS native tray quit drains service, exits process, releases both ports',flush=True)
    finally:
        if p.poll() is None:
            p.terminate();p.wait(timeout=10)
        # The private runtime may hold an owner-only WebView profile. Leave
        # the isolated temp directory if Windows refuses cleanup.
        assert work.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())
        shutil.rmtree(work,ignore_errors=True)
if __name__=='__main__':main()
