
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>
#if defined(HUFU_DESKTOP)
#include "tray_windows.hpp"
#endif
#if defined(HUFU_DESKTOP)
// Explorer-launched GUI processes have no console. Keep a small, local
// diagnostic record of startup milestones (no arguments or key material).
static void startupLog(const char* stage,long value) {
  wchar_t path[32768];DWORD n=GetModuleFileNameW(nullptr,path,32768);
  if(!n||n>=32768)return;
  while(n&&path[n-1]!=L'\\'&&path[n-1]!=L'/')--n;
  if(!n||n+24>=32768)return;
  path[n]=0;StringCchCatW(path,32768,L"data");
  CreateDirectoryW(path,nullptr);
  DWORD attrs=GetFileAttributesW(path);
  if(attrs==INVALID_FILE_ATTRIBUTES||!(attrs&FILE_ATTRIBUTE_DIRECTORY)||(attrs&FILE_ATTRIBUTE_REPARSE_POINT))return;
  StringCchCatW(path,32768,L"\\startup.log");
  HANDLE f=CreateFileW(path,FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,
      FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
  if(f==INVALID_HANDLE_VALUE)return;
  BY_HANDLE_FILE_INFORMATION info={};
  if(!GetFileInformationByHandle(f,&info)||(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)){CloseHandle(f);return;}
  DWORD il=0;HANDLE tok=nullptr;
  if(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&tok)){
    BYTE buf[256];DWORD used=0;
    if(GetTokenInformation(tok,TokenIntegrityLevel,buf,sizeof(buf),&used)){
      auto label=reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buf);
      auto sid=label->Label.Sid;
      if(IsValidSid(sid))il=*GetSidSubAuthority(sid,*GetSidSubAuthorityCount(sid)-1);
    }
    CloseHandle(tok);
  }
  SYSTEMTIME t;GetLocalTime(&t);char line[256];
  if(SUCCEEDED(StringCchPrintfA(line,256,"%04u-%02u-%02u %02u:%02u:%02u PID=%lu IL=0x%lx %s=%ld\r\n",
      t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,GetCurrentProcessId(),il,stage,value))){
    DWORD written;WriteFile(f,line,lstrlenA(line),&written,nullptr);
  }
  CloseHandle(f);
}
static const wchar_t suffix[] = L"runtime\\hufu-desktop-core.dll";
#elif defined(HUFU_WEB)
static const wchar_t suffix[] = L"runtime\\hufu-web-core.dll";
#else
static const wchar_t suffix[] = L"runtime\\hufu-cli-core.dll";
#endif
static int failure(const wchar_t* message) {
#if defined(HUFU_DESKTOP)
  MessageBoxW(NULL, message, L"Hufu", MB_OK | MB_ICONERROR);
#else
  DWORD ignored;
  WriteConsoleW(GetStdHandle(STD_ERROR_HANDLE),message,(DWORD)lstrlenW(message),&ignored,NULL);
#endif
  return 1;
}
static HANDLE packageLock = INVALID_HANDLE_VALUE;
static bool distributionGate(const wchar_t* base, DWORD n) {
  wchar_t p[32768]; if(n+32 >= 32768) return false;
  for(DWORD i=0;i<n;++i)p[i]=base[i]; p[n]=0;
  const wchar_t lockSuffix[]=L".hufu-update.lock";
  for(DWORD i=0;i<sizeof(lockSuffix)/sizeof(lockSuffix[0]);++i)p[n+i]=lockSuffix[i];
  packageLock=CreateFileW(p,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
  if(packageLock==INVALID_HANDLE_VALUE){
    DWORD e=GetLastError();
    if(e==ERROR_SHARING_VIOLATION||e==ERROR_LOCK_VIOLATION) return false;
    // Read-only installations remain usable and cannot run the update helper.
    if(e!=ERROR_ACCESS_DENIED&&e!=ERROR_WRITE_PROTECT)return false;
  }
  const wchar_t journal[]=L".hufu-update-pending";
  for(DWORD i=0;i<sizeof(journal)/sizeof(journal[0]);++i)p[n+i]=journal[i];
  DWORD attrs=GetFileAttributesW(p);
  return attrs==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND;
}
static int run() {
  wchar_t path[32768]; DWORD n=GetModuleFileNameW(NULL,path,32768);
  if (!n || n>=32768) return failure(L"Hufu: cannot locate executable.");
  while (n && path[n-1]!=L'\\' && path[n-1]!=L'/') --n;
  if (!n || n+sizeof(suffix)/sizeof(suffix[0])>=32768) return failure(L"Hufu: invalid installation path.");
  if (!distributionGate(path,n)) return failure(L"Hufu: update in progress or interrupted. Wait, or run runtime\\hufu-updater.exe --recover before restarting.");
  for (DWORD i=0;i<sizeof(suffix)/sizeof(suffix[0]);++i) path[n+i]=suffix[i];
  HMODULE module=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!module) {
#if defined(HUFU_DESKTOP)
    startupLog("load-dll-error",GetLastError());
#endif
    return failure(L"Hufu: cannot load core DLL from runtime directory.");
  }
  using Run = int (__cdecl*)();
  const auto entry=reinterpret_cast<Run>(GetProcAddress(module,"HufuRun"));
  if (!entry) {
#if defined(HUFU_DESKTOP)
    startupLog("missing-core-export",GetLastError());
#endif
    return failure(L"Hufu: missing HufuRun export.");
  }
#if defined(HUFU_DESKTOP)
  auto trayAction=reinterpret_cast<hufu_tray::Action>(GetProcAddress(module,"HufuTrayAction"));
  // The current core exports the internal in-process interface. Fall back to
  // the old Wails tray when creating the native notification thread fails.
  startupLog("dll-loaded",1);
  startupLog("tray-thread",trayAction && hufu_tray::start(trayAction));
  startupLog("go-core-enter",1);
#endif
  int result=entry(); // no child process; the service runs inside this host.
#if defined(HUFU_DESKTOP)
  startupLog("go-core-exit",result);
  hufu_tray::stop();
#endif
  return result;
}
#if defined(HUFU_DESKTOP)
int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR args,int){
  while(args && (*args==L' '||*args==L'\t'))++args;
  // Gate ordinary double-click/serve starts before the Go runtime binds ports.
  // Explicitly configured instances retain their independent CLI semantics.
  bool ordinary=(!args||!*args||lstrcmpiW(args,L"serve")==0);
  startupLog("native-entry",ordinary?1:0);
  int acquired=hufu_tray::acquireGate(ordinary);
  startupLog("instance-guard",acquired);
  if(acquired<=0)return acquired<0?failure(L"Hufu: cannot establish desktop instance guard."):0;
  return run();
}
#else
int wmain(int,wchar_t**){return run();}
#endif
