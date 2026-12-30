
#include <windows.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <vector>
#include <string>
int wmain(int argc,wchar_t** argv) {
  const wchar_t* gcc=_wgetenv(L"HUFU_REAL_CC");
  const wchar_t* objcopy=_wgetenv(L"HUFU_REAL_OBJCOPY");
  if(!gcc || !objcopy) return 127;
  std::vector<const wchar_t*> args; args.push_back(gcc);
  const wchar_t* output=nullptr;
  for(int i=1;i<argc;i++) {args.push_back(argv[i]);if(wcscmp(argv[i],L"-o")==0 && i+1<argc)output=argv[i+1];else if(argv[i][0]==L'-' && argv[i][1]==L'o' && argv[i][2])output=argv[i]+2;}
  args.push_back(nullptr);
  intptr_t result=_wspawnv(_P_WAIT,gcc,args.data());
  if(result!=0 || !output) return (int)result;
  FILE* file=_wfopen(output,L"rb"); if(!file) return 0;
  unsigned char magic[4]={};const auto n=fread(magic,1,4,file);fclose(file);
  if(n!=4 || magic[0]!=0 || magic[1]!=0 || magic[2]!=255 || magic[3]!=255)return 0;
  std::wstring tmp=std::wstring(output)+L".stdcoff";
  const wchar_t* av[]={objcopy,L"-O",L"pe-x86-64",output,tmp.c_str(),nullptr};
  intptr_t c=_wspawnv(_P_WAIT,objcopy,av);if(c!=0)return (int)c;
  if(!MoveFileExW(tmp.c_str(),output,MOVEFILE_REPLACE_EXISTING))return 1;
  return 0;
}
