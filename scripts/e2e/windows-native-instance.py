#!/usr/bin/env python3
"""Test actual duplicate-launch dialogs on a private non-input Windows desktop."""
import ctypes as C
from ctypes import wintypes as W
import importlib.util
import os, shutil, subprocess, sys, tempfile, time, uuid
from pathlib import Path

spec=importlib.util.spec_from_file_location('tray_regression',Path(__file__).with_name('windows-native-tray.py'))
t=importlib.util.module_from_spec(spec);spec.loader.exec_module(t)
u=t.u;k=C.WinDLL('kernel32',use_last_error=True)
u.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p]
u.CreateDesktopW.restype=W.HANDLE
u.CloseDesktop.argtypes=[W.HANDLE]
u.SetThreadDesktop.argtypes=[W.HANDLE];u.SetThreadDesktop.restype=W.BOOL
u.GetThreadDesktop.argtypes=[W.DWORD];u.GetThreadDesktop.restype=W.HANDLE
u.GetDlgItem.argtypes=[W.HWND,C.c_int];u.GetDlgItem.restype=W.HWND
u.PostMessageW.argtypes=[W.HWND,W.UINT,W.WPARAM,W.LPARAM]
class Startup(C.Structure):
    _fields_=[('cb',W.DWORD),('lpReserved',W.LPWSTR),('lpDesktop',W.LPWSTR),('lpTitle',W.LPWSTR),
              *[(x,W.DWORD) for x in ('dwX','dwY','dwXSize','dwYSize','dwXCountChars','dwYCountChars','dwFillAttribute','dwFlags')],
              ('wShowWindow',W.WORD),('cbReserved2',W.WORD),('lpReserved2',C.c_void_p),
              ('hStdInput',W.HANDLE),('hStdOutput',W.HANDLE),('hStdError',W.HANDLE)]
class ProcessInfo(C.Structure):
    _fields_=[('hProcess',W.HANDLE),('hThread',W.HANDLE),('dwProcessId',W.DWORD),('dwThreadId',W.DWORD)]
k.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(Startup),C.POINTER(ProcessInfo)]
k.CreateProcessW.restype=W.BOOL
k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];k.WaitForSingleObject.restype=W.DWORD
k.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)]
k.TerminateProcess.argtypes=[W.HANDLE,W.UINT]
k.CloseHandle.argtypes=[W.HANDLE]
def launch(exe, env, desk):
    si=Startup();si.cb=C.sizeof(si);si.lpDesktop='winsta0\\'+desk
    pi=ProcessInfo()
    cmd=C.create_unicode_buffer(subprocess.list2cmdline([str(exe)]))
    block=C.create_unicode_buffer('\0'.join(k+'='+v for k,v in sorted(env.items(),key=lambda kv:kv[0].lower()))+'\0\0')
    if not k.CreateProcessW(str(exe),cmd,None,None,False,0x400,block,str(exe.parent),C.byref(si),C.byref(pi)):
        raise C.WinError(C.get_last_error())
    k.CloseHandle(pi.hThread)
    return pi
def result(pi, timeout):
    if k.WaitForSingleObject(pi.hProcess,timeout)!=0:return None
    code=W.DWORD();k.GetExitCodeProcess(pi.hProcess,C.byref(code));return code.value
def dialog(pid):
    matches=[]
    @t.enumproc
    def visit(hwnd,_):
        p=W.DWORD();u.GetWindowThreadProcessId(hwnd,C.byref(p))
        name=C.create_unicode_buffer(64)
        if p.value==pid and u.GetClassNameW(hwnd,name,64) and name.value=='#32770':
            # Confirm these are the three actual Yes/No/Cancel controls.
            if all(u.GetDlgItem(hwnd,i) for i in (6,7,2)):matches.append(hwnd)
        return True
    u.EnumWindows(visit,0)
    return matches[0] if matches else None

def choose(hwnd, answer):
    assert u.PostMessageW(hwnd,0x0111,answer,u.GetDlgItem(hwnd,answer))
def main():
    work=Path(tempfile.mkdtemp(prefix='hufu-private-instance-'))
    desk='HufuRegression'+uuid.uuid4().hex
    olddesk=u.GetThreadDesktop(k.GetCurrentThreadId())
    hd=u.CreateDesktopW(desk,None,None,0,0x01ff,None)
    if not hd:raise C.WinError(C.get_last_error())
    procs=[]
    try:
        if not u.SetThreadDesktop(hd):raise C.WinError(C.get_last_error())
        for name in ('hufud-desktop.exe','runtime','resources'):
            src=t.PACKAGE/name; target=work/name
            if src.is_dir():shutil.copytree(src,target)
            else:shutil.copy2(src,target)
        a,b=t.free_port(),t.free_port()
        while a==b:b=t.free_port()
        env={key:v for key,v in os.environ.items() if not key.startswith('HUFU_')}
        env.update(HUFU_DESKTOP_BACKGROUND='1',HUFU_DATA_DIR=str(work/'data'),HUFU_ADMIN_ADDR=f'127.0.0.1:{a}',HUFU_TUNNEL_ADDR=f'127.0.0.1:{b}')
        exe=work/'hufud-desktop.exe'
        first=launch(exe,env,desk);procs.append(first)
        h=t.wait(lambda:t.tray(first.dwProcessId),30)
        # The private desktop has no Explorer, but the real host, WebView2 and
        # backend still run; bit 2 confirms Go's desktop event loop is ready.
        t.wait(lambda:(t.message(h,0x8000+74) or 0)&2,45)
        for answer,label in ((2,'Cancel'),(7,'Open existing')):
            second=launch(exe,env,desk);procs.append(second)
            d=t.wait(lambda:dialog(second.dwProcessId),15);choose(d,answer)
            assert result(second,10000)==0,label
            assert result(first,0) is None,label
            print('PASS duplicate choice:',label,flush=True)
        second=launch(exe,env,desk);procs.append(second)
        d=t.wait(lambda:dialog(second.dwProcessId),15);choose(d,6)
        assert result(first,20000)==0,'original process did not exit normally'
        h2=t.wait(lambda:t.tray(second.dwProcessId),30)
        t.wait(lambda:(t.message(h2,0x8000+74) or 0)&2,45)
        assert t.message(h2,0x8000+73)==1
        assert result(second,25000)==0
        print('PASS duplicate restart drains old process and starts replacement',flush=True)
    finally:
        for pi in procs:
            if result(pi,0) is None:k.TerminateProcess(pi.hProcess,1);result(pi,5000)
            k.CloseHandle(pi.hProcess)
        u.SetThreadDesktop(olddesk);u.CloseDesktop(hd)
        assert work.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())
        shutil.rmtree(work,ignore_errors=True)
if __name__=='__main__':main()
