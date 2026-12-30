#pragma once
#include <shellapi.h>
#include <strsafe.h>
#include <stdint.h>
#include <initializer_list>

namespace hufu_tray {
using Action = int (__cdecl*)(int);
static Action core = nullptr;
static HWND trayWindow = nullptr;
static HANDLE ready = nullptr;
static HANDLE thread = nullptr;
static HICON icon = nullptr;
static bool added = false;
static bool ownsIcon = false;
static bool requestShow = false;
static bool requestQuit = false;
static UINT taskbarCreated = 0;
static int lastState = -1;
static int lastRegistration = -1;
static wchar_t identity[64] = {};
static wchar_t executable[32768] = {};
static constexpr UINT callback = WM_APP+71, activate = WM_APP+72, quit = WM_APP+73, query = WM_APP+74;
static constexpr UINT id = 1;
static constexpr UINT openItem=101, copyItem=102, killItem=103, exitItem=104;

static bool initialiseIdentity(bool ordinary) {
  DWORD n=GetModuleFileNameW(nullptr,executable,32768);
  if (!n || n>=32768) return false;
  // A per-installation, per-session name. Lowercase the path so case-only
  // aliases share a gate; no credential or public network channel involved.
  wchar_t lower[32768]; lstrcpyW(lower,executable); CharLowerBuffW(lower,n);
  uint64_t hash=14695981039346656037ULL;
  for (DWORD i=0;i<n;++i) { hash^=static_cast<uint16_t>(lower[i]); hash*=1099511628211ULL; }
  // Bare launches with explicitly different environment configurations are
  // independent, while identical ones still share the instance gate.
  for (const wchar_t* key : {L"HUFU_DATA_DIR", L"HUFU_ADMIN_ADDR", L"HUFU_TUNNEL_ADDR"}) {
    wchar_t value[32768]={};DWORD count=GetEnvironmentVariableW(key,value,32768);
    hash^=0xffff;hash*=1099511628211ULL;
    if(count && count<32768) for(DWORD i=0;i<count;++i){hash^=static_cast<uint16_t>(value[i]);hash*=1099511628211ULL;}
  }
  if(!ordinary){hash^=GetCurrentProcessId();hash*=1099511628211ULL;}
  return SUCCEEDED(StringCchPrintfW(identity,64,L"HufuTray-%016llx",static_cast<unsigned long long>(hash)));
}
static bool sameImage(HANDLE p) {
  wchar_t other[32768]; DWORD n=32768;
  return QueryFullProcessImageNameW(p,0,other,&n) &&
      CompareStringOrdinal(other,n,executable,-1,TRUE)==CSTR_EQUAL;
}
static HWND oldWindow() {
  HWND w = FindWindowW(identity, identity);
  if (!w) return nullptr;
  DWORD pid=0; GetWindowThreadProcessId(w,&pid);
  if (!pid || pid==GetCurrentProcessId()) return nullptr;
  HANDLE p=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
  if (!p) return nullptr;
  bool ok=sameImage(p); CloseHandle(p);
  return ok?w:nullptr;
}
static bool send(HWND w,UINT message) {
  DWORD_PTR result=0;
  return SendMessageTimeoutW(w,message,0,0,SMTO_ABORTIFHUNG|SMTO_BLOCK,2000,&result)!=0 && result==1;
}
static HANDLE gate = nullptr;
static int acquireGate(bool useGate) {
  if (!initialiseIdentity(useGate)) return -1;
  if (!useGate) return 1;
  wchar_t name[96]; StringCchPrintfW(name,96,L"Local\\%ls-mutex",identity);
  gate=CreateMutexW(nullptr,TRUE,name);
  DWORD err=GetLastError();
  if (!gate) return -1;
  if (err!=ERROR_ALREADY_EXISTS) return 1;
  // A simultaneous launch may be between claiming the mutex and creating
  // the tray window. Wait briefly before asking the user.
  HWND w=nullptr;
  for (int i=0;i<40 && !(w=oldWindow());++i) {
    DWORD result=WaitForSingleObject(gate,100);
    if (result==WAIT_OBJECT_0 || result==WAIT_ABANDONED) return 1;
  }
  if (!w) {
    MessageBoxW(nullptr,L"\u864e\u7b26\u6b63\u5728\u542f\u52a8\u6216\u5173\u95ed\uff0c\u8bf7\u7a0d\u540e\u91cd\u8bd5\u3002",L"Hufu",MB_OK|MB_ICONINFORMATION);
    CloseHandle(gate);gate=nullptr;return 0;
  }
  DWORD pid=0;GetWindowThreadProcessId(w,&pid);
  HANDLE process=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
  if (!process || !sameImage(process)) {
    if(process)CloseHandle(process); CloseHandle(gate);gate=nullptr;return 0;
  }
  wchar_t msg[512];
  StringCchPrintfW(msg,512,L"\u864e\u7b26\u5df2\u5728\u8fd0\u884c\uff08PID %lu\uff09\u3002\r\n\r\n\u662f\uff1a\u9000\u51fa\u539f\u6709\u864e\u7b26\uff0c\u91cd\u65b0\u542f\u52a8\u3002\r\n\u5426\uff1a\u6253\u5f00\u73b0\u6709\u7a97\u53e3\u3002\r\n\u53d6\u6d88\uff1a\u4e0d\u505a\u4efb\u4f55\u64cd\u4f5c\u3002",pid);
  int choice=MessageBoxW(nullptr,msg,L"\u864e\u7b26\u5df2\u8fd0\u884c",MB_YESNOCANCEL|MB_ICONQUESTION|MB_DEFBUTTON2|MB_SETFOREGROUND);
  if (choice==IDNO) {
    send(w,activate);
  } else if (choice==IDYES) {
    // Ask the existing instance to drain active streams before closing.
    send(w,quit);
    if (WaitForSingleObject(process,12000)!=WAIT_OBJECT_0 &&
        MessageBoxW(nullptr,L"\u539f\u6709\u864e\u7b26\u5c1a\u672a\u5b8c\u6210\u9000\u51fa\u3002\u662f\u5426\u5f3a\u5236\u7ed3\u675f\u8be5\u864e\u7b26\u8fdb\u7a0b\uff1f\u6b64\u64cd\u4f5c\u4f1a\u4e2d\u65ad\u6b63\u5728\u8fd0\u884c\u7684\u8fde\u63a5\u3002",L"\u786e\u8ba4\u5f3a\u5236\u9000\u51fa",MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)==IDYES) {
      HANDLE kill=OpenProcess(PROCESS_TERMINATE|SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
      // The original handle stays open, so PID reuse cannot redirect this
      // action to a different process. Even so recheck the image.
      if (kill) {
        if(sameImage(kill)) { TerminateProcess(kill,1);WaitForSingleObject(kill,5000); }
        CloseHandle(kill);
      }
    }
    if (WaitForSingleObject(process,0)==WAIT_OBJECT_0) {
      CloseHandle(process);
      DWORD result=WaitForSingleObject(gate,5000);
      if(result==WAIT_OBJECT_0 || result==WAIT_ABANDONED) return 1;
      CloseHandle(gate);gate=nullptr;return 0;
    }
  }
  CloseHandle(process); CloseHandle(gate);gate=nullptr;return 0;
}
static NOTIFYICONDATAW data(HWND w) {
  NOTIFYICONDATAW n={};n.cbSize=sizeof(n);n.hWnd=w;n.uID=id;return n;
}
static const wchar_t* tooltip(int state) {
  if(state<0)return L"Hufu - \u542f\u52a8\u4e2d";
  switch(state&3) {
    case 1:return L"Hufu - \u6709\u5f85\u786e\u8ba4\u8bbe\u5907";
    case 2:return L"Hufu - \u5168\u5c40\u7194\u65ad\u4e2d";
    default:return L"Hufu - \u6b63\u5e38\u8fd0\u884c";
  }
}
static void update(HWND w) {
  int state=core?core(0):-1;
  if(state<0) return;
  if(requestShow){requestShow=false;core(1);}
  if(requestQuit){requestQuit=false;core(2);return;}
  if(!added || state!=lastState) {
    NOTIFYICONDATAW n=data(w);
    n.uFlags=NIF_ICON|NIF_MESSAGE|NIF_TIP|NIF_SHOWTIP;
    n.uCallbackMessage=callback;n.hIcon=icon;
    StringCchCopyW(n.szTip,ARRAYSIZE(n.szTip),tooltip(state));
    if(!added) {
      added=Shell_NotifyIconW(NIM_ADD,&n)!=FALSE;
      if(added){n.uVersion=NOTIFYICON_VERSION_4;Shell_NotifyIconW(NIM_SETVERSION,&n);}
    }else if(!Shell_NotifyIconW(NIM_MODIFY,&n)) added=false;
    lastState=state;
  }
  const int registration=added?1:0;
  if(registration!=lastRegistration){
    core(added?5:6);lastRegistration=registration;
  }
}
static HMENU makeMenu(int state) {
  HMENU m=CreatePopupMenu();
  if(!m)return nullptr;
  AppendMenuW(m,MF_STRING,openItem,L"\u6253\u5f00\u864e\u7b26");
  AppendMenuW(m,MF_STRING|((state&4)?MF_ENABLED:MF_GRAYED),copyItem,L"\u590d\u5236 SPKI \u6307\u7eb9");
  AppendMenuW(m,MF_SEPARATOR,0,nullptr);
  AppendMenuW(m,MF_STRING|((state&8)?MF_ENABLED:MF_GRAYED),killItem,
      (state&3)==2?L"\u89e3\u9664\u5168\u5c40\u7194\u65ad":L"\u5f00\u542f\u5168\u5c40\u7194\u65ad");
  AppendMenuW(m,MF_SEPARATOR,0,nullptr);
  AppendMenuW(m,MF_STRING,exitItem,L"\u9000\u51fa\u864e\u7b26");
  SetMenuDefaultItem(m,openItem,FALSE);return m;
}
static void showMenu(HWND w) {
  int state=core?core(0):-1;if(state<0)return;
  HMENU m=makeMenu(state);if(!m)return;
  POINT pt={};GetCursorPos(&pt);SetForegroundWindow(w);
  UINT command=TrackPopupMenu(m,TPM_RETURNCMD|TPM_RIGHTBUTTON|TPM_NONOTIFY,pt.x,pt.y,0,w,nullptr);
  DestroyMenu(m);PostMessageW(w,WM_NULL,0,0);
  switch(command){case openItem:core(1);break;case copyItem:core(3);break;case killItem:core(4);break;case exitItem:core(2);break;}
}
static LRESULT CALLBACK wndProc(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
  if(taskbarCreated && msg==taskbarCreated){added=false;update(w);return 0;}
  switch(msg){
    case WM_TIMER:update(w);return 0;
    case activate:requestShow=true;update(w);return 1;
    case quit:requestQuit=true;update(w);return 1;
    case query: {
      // A read-only diagnostic for the local regression harness, not an
      // HTTP endpoint. Check both genuine registration and the native menu.
      HMENU menu=makeMenu(lastState);int count=menu?GetMenuItemCount(menu):0;
      if(menu)DestroyMenu(menu);
      return (added?1:0)|(lastState>=0?2:0)|(count<<8);
    }
    case callback:
      switch(LOWORD(lp)){
        case WM_CONTEXTMENU:case WM_RBUTTONUP:showMenu(w);break;
        case NIN_SELECT:case NIN_KEYSELECT:case WM_LBUTTONUP:requestShow=true;update(w);break;
      }return 0;
    case WM_CLOSE:DestroyWindow(w);return 0;
    case WM_DESTROY:{
      KillTimer(w,1);if(added){auto n=data(w);Shell_NotifyIconW(NIM_DELETE,&n);added=false;}
      PostQuitMessage(0);return 0;
    }
  }
  return DefWindowProcW(w,msg,wp,lp);
}
static DWORD WINAPI messageLoop(LPVOID) {
  taskbarCreated=RegisterWindowMessageW(L"TaskbarCreated");
  HINSTANCE h=GetModuleHandleW(nullptr);
  WNDCLASSW wc={};wc.lpfnWndProc=wndProc;wc.hInstance=h;wc.lpszClassName=identity;
  if(RegisterClassW(&wc)) {
    // Hidden top-level window receives Explorer/TaskbarCreated broadcasts.
    trayWindow=CreateWindowExW(WS_EX_TOOLWINDOW,identity,identity,WS_POPUP,0,0,0,0,nullptr,nullptr,h,nullptr);
  }
  if(trayWindow) {
    HICON small=nullptr; if(ExtractIconExW(executable,0,nullptr,&small,1)>0 && small){icon=small;ownsIcon=true;}
    else icon=LoadIconW(nullptr,IDI_APPLICATION);
    SetTimer(trayWindow,1,500,nullptr);
  }
  SetEvent(ready);
  if(trayWindow){MSG msg;while(GetMessageW(&msg,nullptr,0,0)>0){TranslateMessage(&msg);DispatchMessageW(&msg);}}
  if(ownsIcon)DestroyIcon(icon);
  return 0;
}
static bool start(Action action) {
  core=action;if(!core)return false;
  ready=CreateEventW(nullptr,TRUE,FALSE,nullptr);if(!ready)return false;
  thread=CreateThread(nullptr,0,messageLoop,nullptr,0,nullptr);
  if(!thread){CloseHandle(ready);ready=nullptr;return false;}
  WaitForSingleObject(ready,INFINITE);
  CloseHandle(ready);ready=nullptr;
  if(!trayWindow)return false;
  core(-1);return true;
}
static void stop() {
  if(trayWindow)PostMessageW(trayWindow,WM_CLOSE,0,0);
  if(thread){WaitForSingleObject(thread,3000);CloseHandle(thread);}
  if(gate){ReleaseMutex(gate);CloseHandle(gate);gate=nullptr;}
}
} // namespace hufu_tray
