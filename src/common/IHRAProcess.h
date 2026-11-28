#pragma once
#include <spawn.h>
#include <sys/wait.h>
#include <errno.h>
#include <string.h>

// WNOWAIT不抢走原生宿主的回收状态；ECHILD也能排除已回收后复用的PID。
static BOOL IHRAIsOwnedActiveChild(pid_t pid){
 if(pid<=1)return NO;siginfo_t info={0};int result;
 do{result=waitid(P_PID,(id_t)pid,&info,WEXITED|WSTOPPED|WNOHANG|WNOWAIT);}while(result<0&&errno==EINTR);
 return !result&&(!info.si_pid||!(info.si_code==CLD_EXITED||info.si_code==CLD_KILLED||info.si_code==CLD_DUMPED));
}
