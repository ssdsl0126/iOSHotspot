#pragma once
#include <spawn.h>
#include <sys/wait.h>
#include <errno.h>
#include <string.h>

// 仅挂起本次新建的通告子进程；原生宿主和已有通告进程继续运行。
static int IHSpawnSuspendedRA(int (*spawn)(pid_t*,const char*,const posix_spawn_file_actions_t*,const posix_spawnattr_t*,char*const*,char*const*),pid_t *pid,const char *path,const posix_spawn_file_actions_t *actions,const posix_spawnattr_t *attributes,char *const *argv,char *const *environment){
 posix_spawnattr_t own;if(posix_spawnattr_init(&own))return EINVAL;
 short flags=0;int code=0;
 if(attributes){
  code=posix_spawnattr_getflags(attributes,&flags);
  sigset_t sigdefault,sigmask;pid_t pgroup=0;
  if(!code&&(flags&POSIX_SPAWN_SETSIGDEF)){code=posix_spawnattr_getsigdefault(attributes,&sigdefault);if(!code)code=posix_spawnattr_setsigdefault(&own,&sigdefault);}
  if(!code&&(flags&POSIX_SPAWN_SETSIGMASK)){code=posix_spawnattr_getsigmask(attributes,&sigmask);if(!code)code=posix_spawnattr_setsigmask(&own,&sigmask);}
  if(!code&&(flags&POSIX_SPAWN_SETPGROUP)){code=posix_spawnattr_getpgroup(attributes,&pgroup);if(!code)code=posix_spawnattr_setpgroup(&own,pgroup);}
 }
 if(!code)code=posix_spawnattr_setflags(&own,flags|POSIX_SPAWN_START_SUSPENDED);
 if(!code)code=spawn(pid,path,actions,&own,argv,environment);
 posix_spawnattr_destroy(&own);return code;
}

// WNOWAIT不抢走原生宿主的回收状态；ECHILD也能排除已回收后复用的PID。
static BOOL IHRAIsOwnedActiveChild(pid_t pid){
 if(pid<=1)return NO;siginfo_t info={0};int result;
 do{result=waitid(P_PID,(id_t)pid,&info,WEXITED|WSTOPPED|WNOHANG|WNOWAIT);}while(result<0&&errno==EINTR);
 return !result&&(!info.si_pid||!(info.si_code==CLD_EXITED||info.si_code==CLD_KILLED||info.si_code==CLD_DUMPED));
}
