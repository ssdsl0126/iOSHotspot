#include <poll.h>
#include <errno.h>
// 模拟 iOS 15 控制中心宿主拒绝 poll，验证通信不依赖该系统调用。
static int HostPoll(struct pollfd *descriptors, nfds_t count, int timeout) {
    errno = EPERM; return -1;
}
#define poll HostPoll
#import "../src/common/IHProtocol.m"
#undef poll
#include <sys/wait.h>
static int checks;
static void Check(BOOL value,NSString *message){checks++;if(!value){fprintf(stderr,"FAIL %s\n",message.UTF8String);exit(1);}printf("PASS %s\n",message.UTF8String);}
static void RunServer(BOOL drip,BOOL longPath){
    NSString *cwd=NSFileManager.defaultManager.currentDirectoryPath;
    NSString *directory=longPath?[NSTemporaryDirectory() stringByAppendingPathComponent:[@"long-ipc-" stringByPaddingToLength:170 withString:@"x" startingAtIndex:0]]:nil;
    if(directory)[NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *path=[NSString stringWithFormat:@"/tmp/ih-ipc-%d.sock",getpid()];
    if(longPath)path=[directory stringByAppendingPathComponent:@"control.sock"];
    int server=socket(AF_UNIX,SOCK_STREAM,0);
    Check(IHUnixSocketOperation(server,path,YES)==0&&listen(server,1)==0,@"本地测试socket监听成功");
    pid_t child=fork();if(!child){signal(SIGPIPE,SIG_IGN);int client=accept(server,NULL,NULL);char bytes[1024];while(read(client,bytes,sizeof(bytes))>0){}
        const char *response="{\"ok\":true}";
        for(size_t i=0;i<strlen(response);i++){if(drip)usleep(40000);if(write(client,response+i,1)!=1)break;}
        close(client);close(server);_exit(0);
    }
    NSError *error=nil;double before=IHMonotonicTime();NSDictionary *value=IHRequestAtPath(@{@"command":@"status"},path,0.15,&error);double elapsed=IHMonotonicTime()-before;
    if(drip)Check(!value&&error.code==ETIMEDOUT&&elapsed<0.35,@"分段回包不能重置整个IPC期限");
    else Check([value[@"ok"] boolValue]&&!error,@"正常分段JSON与EOF仍可完整接收");
    close(server);unlink(path.fileSystemRepresentation);waitpid(child,NULL,0);
    if(longPath){Check([NSFileManager.defaultManager.currentDirectoryPath isEqual:cwd],@"长路径通信不改变宿主进程工作目录");[NSFileManager.defaultManager removeItemAtPath:directory error:nil];}
}
int main(void){@autoreleasepool{RunServer(NO,NO);RunServer(YES,NO);RunServer(NO,YES);Check(IHVPNCleanupTimeout<IHVPNStopTimeout&&IHVPNStopTimeout+IHRadioStopTimeout<IHMutationRequestTimeout&&IHMutationRequestTimeout+IHStatusRequestTimeout<IHHotspotTransitionTimeout,@"清理、父进程、IPC、含排队的界面期限逐层留有余量");printf("%d protocol checks passed\n",checks);return 0;}}
