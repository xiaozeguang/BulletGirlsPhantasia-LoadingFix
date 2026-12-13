#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <mmsystem.h>
#include <algorithm>
#include <cstdio>
#include <map>
#include <vector>
#include <string>
#pragma comment(lib,"winmm")
#pragma comment(lib,"psapi")
using u64 = unsigned long long;
using namespace std;
const wchar_t gamePath[]=LR"(D:\SteamLibrary\steamapps\common\OP2\game.exe)";
HANDLE game;
DWORD pid;
u64 base;
map<u64,pair<u64,string>> mods;
struct Thread {
    DWORD id;
    HANDLE h;
    u64 start,cycles=0,delta=0;
};
map<DWORD,Thread> threads;
DWORD mainThread;
FILE *fp,*samplesOut;
static u64 clockms(){return GetTickCount64();}
static u64 ft(FILETIME x){return (u64(x.dwHighDateTime)<<32)|x.dwLowDateTime;}
static bool findGame(){
    HANDLE ps=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    PROCESSENTRY32W p={sizeof(p)};
    for(bool more=Process32FirstW(ps,&p);more;more=Process32NextW(ps,&p)){
        if(_wcsicmp(p.szExeFile,L"game.exe"))continue;
        HANDLE h=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE,FALSE,p.th32ProcessID);
        if(!h) continue;
        wchar_t path[1024];DWORD n=1024;
        if(QueryFullProcessImageNameW(h,0,path,&n)&&!_wcsicmp(path,gamePath)){
            pid=p.th32ProcessID;game=h;CloseHandle(ps);return true;
        }
        CloseHandle(h);
    }
    CloseHandle(ps);return false;
}
static void modules(){
    HMODULE m[1024];DWORD size=0;
    if(!EnumProcessModules(game,m,sizeof(m),&size))return;
    mods.clear();
    for(unsigned int i=0;i<min<DWORD>(1024,size/sizeof(HMODULE));i++){
        char name[MAX_PATH]={};MODULEINFO info;
        if(!GetModuleInformation(game,m[i],&info,sizeof(info))||!GetModuleBaseNameA(game,m[i],name,MAX_PATH))continue;
        if(!_stricmp(name,"game.exe"))base=u64(m[i]);
        mods[u64(m[i])]={info.SizeOfImage,name};
    }
}
static void refresh(){
    for(auto it=threads.begin();it!=threads.end();){
        if(WaitForSingleObject(it->second.h,0)==WAIT_OBJECT_0){CloseHandle(it->second.h);it=threads.erase(it);}
        else ++it;
    }
    HANDLE ts=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);
    THREADENTRY32 t={sizeof(t)};
    for(bool more=Thread32First(ts,&t);more;more=Thread32Next(ts,&t)){
        if(t.th32OwnerProcessID!=pid||threads.count(t.th32ThreadID))continue;
        HANDLE h=OpenThread(THREAD_QUERY_INFORMATION|THREAD_GET_CONTEXT|THREAD_SUSPEND_RESUME|SYNCHRONIZE,FALSE,t.th32ThreadID);
        if(!h)continue;
        FILETIME c,e,k,u;
        if(GetProcessIdOfThread(h)!=pid||!GetThreadTimes(h,&c,&e,&k,&u)){CloseHandle(h);continue;}
        Thread a{t.th32ThreadID,h,ft(c)};QueryThreadCycleTime(h,&a.cycles);threads.emplace(a.id,a);
    }
    CloseHandle(ts);
    u64 earliest=~0ULL;
    for(auto& [id,a]:threads)if(a.start<earliest){earliest=a.start;mainThread=id;}
}
// Keep only code offsets from this one title, never store stack contents.
static void capture(u64 ms,Thread &a){
    CONTEXT ctx={};ctx.ContextFlags=CONTEXT_CONTROL;
    u64 stack[640]={};SIZE_T bytes=0;
    if(SuspendThread(a.h)==DWORD(-1))return;
    bool got=GetThreadContext(a.h,&ctx);
    if(got)ReadProcessMemory(game,(void*)ctx.Rsp,stack,sizeof(stack),&bytes);
    ResumeThread(a.h);
    if(!got)return;
    auto m=mods.upper_bound(ctx.Rip);
    if(m!=mods.begin())--m; if(m==mods.end()||ctx.Rip-m->first>=m->second.first)fprintf(samplesOut,"%llu %lu ? 0",ms,a.id);
    else fprintf(samplesOut,"%llu %lu %s %llx",ms,a.id,m->second.second.c_str(),ctx.Rip-m->first);
    for(size_t i=0,c=0;i<bytes/8 && c<38;i++){
        u64 r=stack[i]-base;
        if(r>=0x1000&&r<0x6cd84f){fprintf(samplesOut," %llx",r);++c;}
    }
    fputc('\n',samplesOut);
}
int main(int argc,char** argv){
    if(argc!=2)return 1;
    string out=argv[1];
    FILE *log=fopen((out+".log").c_str(),"w");
    if(!log)return 1;
    u64 begin=clockms();
    fprintf(log,"Waiting for OP2 only.\n");fflush(log);
    while(!findGame()){
        if(clockms()-begin>1200000||GetFileAttributesA((out+".stop").c_str())!=INVALID_FILE_ATTRIBUTES)return 2;
        Sleep(350);
    }
    for(int i=0;i<50&&!base;i++){modules();if(!base)Sleep(100);}
    if(!base)return 3;
    fp=fopen((out+".csv").c_str(),"w");samplesOut=fopen((out+".stacks").c_str(),"w");
    if(!fp||!samplesOut)return 4;
    SYSTEMTIME local;GetLocalTime(&local);begin=clockms();
    fprintf(log,"PID %lu Start %02u:%02u:%02u.%03u\n",pid,local.wHour,local.wMinute,local.wSecond,local.wMilliseconds);fflush(log);
    fprintf(fp,"ms,readB,reads,other,writeB,user100ns,kern100ns,rss,private,faults,main,cycles\n");
    
    u64 next=0,last=0,modTime=0,turn=0;
    vector<Thread*> top;
    while(WaitForSingleObject(game,0)==WAIT_TIMEOUT && clockms()-begin<900000){
        u64 ms=clockms()-begin;
        if(ms>=next){
            if(ms>=last){
                if(GetFileAttributesA((out+".stop").c_str())!=INVALID_FILE_ATTRIBUTES)break;
                refresh();last=ms+475;fflush(fp);fflush(samplesOut);
            }
            if(ms>=modTime){modules();modTime=ms+4500;}
            IO_COUNTERS io={};GetProcessIoCounters(game,&io);
            FILETIME c,e,k,u;GetProcessTimes(game,&c,&e,&k,&u);
            PROCESS_MEMORY_COUNTERS_EX pm={sizeof(pm)};GetProcessMemoryInfo(game,(PROCESS_MEMORY_COUNTERS*)&pm,sizeof(pm));
            fprintf(fp,"%llu,%llu,%llu,%llu,%llu,%llu,%llu,%zu,%zu,%lu,%lu,",ms,io.ReadTransferCount,io.ReadOperationCount,io.OtherOperationCount,io.WriteTransferCount,ft(u),ft(k),pm.WorkingSetSize,pm.PrivateUsage,pm.PageFaultCount,mainThread);
            top.clear();
            for(auto& [id,a]:threads){
                u64 cyc=0;if(!QueryThreadCycleTime(a.h,&cyc))continue;
                a.delta=cyc-a.cycles;a.cycles=cyc;
                if(a.delta>80000)fprintf(fp,"%lu:%llu ",id,a.delta/1000);
                if(a.delta>350000||id==mainThread)top.push_back(&a);
            }
            fputc('\n',fp);
            sort(top.begin(),top.end(),[](Thread *a,Thread *b){return (a->id==mainThread)!=(b->id==mainThread)? a->id==mainThread:a->delta>b->delta;});
            next=ms+95;
        }
        for(size_t i=0;i<min<size_t>(top.size(),3);i++)capture(ms,*top[i]);
        if(top.size()>3)capture(ms,*top[3+turn++%(top.size()-3)]);
        Sleep(12+int(ms%5));
    }
    fclose(fp);fclose(samplesOut);
    fprintf(log,"Finished %llu ms.\n",clockms()-begin);fclose(log);return 0;
}



