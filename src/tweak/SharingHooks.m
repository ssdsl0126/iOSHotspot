#import "../common/IHSharingRuntime.h"
#import "WiFiPrefix.h"
#import "../common/IHLiveSharing.h"
#import "../common/IHIPv6Handoff.h"
#import "../common/IHRAProcess.h"
#import "../common/IHLiveIPv6RA.h"
#include <xpc/xpc.h>
#include <sys/ioctl.h>
#include <notify.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <sys/file.h>

static int (*originalSysctl)(int*,u_int,void*,size_t*,void*,size_t);
static int (*originalByName)(const char*,void*,size_t*,void*,size_t);
static int (*originalSpawn)(pid_t*,const char*,const posix_spawn_file_actions_t*,const posix_spawnattr_t*,char*const*,char*const*);
static Boolean (*originalAddRule)(void*,uintptr_t,xpc_object_t);
// PF具名接口四个参数全部透传，第三参数及完成回调不能丢失。
static Boolean (*originalCommit)(void*,uintptr_t,uintptr_t,void*);
static NSMutableDictionary *ruleSessions,*diagnostic;
static dispatch_source_t liveRATimer;
static int livePolicyToken=-1;
static BOOL ready,familyGuardReady;
static pid_t managedRAPID;
static NSString *managedRAConfiguration;
static NSString *ruleKey(void *user,uintptr_t transaction){return [NSString stringWithFormat:@"%p:%llu",user,(unsigned long long)transaction];}
static BOOL addPassIPv6(void *user,uintptr_t transaction,NSString *upstream,NSString *bridge,NSString *prefix){
 xpc_object_t rule=xpc_dictionary_create(NULL,NULL,0),from=xpc_dictionary_create(NULL,NULL,0),to=xpc_dictionary_create(NULL,NULL,0);if(!rule||!from||!to)return NO;
 xpc_dictionary_set_uint64(rule,"action",0);xpc_dictionary_set_uint64(rule,"direction",1);xpc_dictionary_set_uint64(rule,"family",AF_INET6);xpc_dictionary_set_uint64(rule,"state",1);
 xpc_dictionary_set_uint64(rule,"rtableid",if_nametoindex(upstream.UTF8String));xpc_dictionary_set_string(rule,"interface",bridge.UTF8String);
 xpc_dictionary_set_string(from,"address-number",prefix.UTF8String);xpc_dictionary_set_string(to,"address-label","any");xpc_dictionary_set_value(rule,"from",from);xpc_dictionary_set_value(rule,"to",to);
 return originalAddRule(user,transaction,rule);
}
static BOOL addNAT66(void *user,uintptr_t transaction,NSString *upstream,NSString *prefix){
 // 沿用系统PF事务及原生NAT字典，不创建额外anchor、不改misd内存或私有对象。
 NSArray *parts=[prefix componentsSeparatedByString:@"/"];struct in6_addr address={0};
 if(parts.count!=2||![parts[1] isEqual:@"64"]||inet_pton(AF_INET6,[parts[0] UTF8String],&address)!=1||address.s6_addr[0]!=0xfd)return NO;
 xpc_object_t rule=xpc_dictionary_create(NULL,NULL,0),from=xpc_dictionary_create(NULL,NULL,0),nat=xpc_dictionary_create(NULL,NULL,0);
 if(!rule||!from||!nat)return NO;
 xpc_dictionary_set_uint64(rule,"action",4);xpc_dictionary_set_string(rule,"interface",upstream.UTF8String);xpc_dictionary_set_uint64(rule,"family",AF_INET6);
 xpc_dictionary_set_uint64(rule,"extfilter",3);xpc_dictionary_set_uint64(rule,"extmap",3);
 xpc_dictionary_set_string(from,"address-number",prefix.UTF8String);xpc_dictionary_set_value(rule,"from",from);
 xpc_dictionary_set_string(nat,"address-dyninterface",[[upstream stringByAppendingString:@":0"] UTF8String]);
 xpc_dictionary_set_uint64(nat,"address-lowPort",0x8000);xpc_dictionary_set_uint64(nat,"address-highPort",0xbfff);xpc_dictionary_set_uint64(nat,"address-portOperator",0);
 xpc_dictionary_set_value(rule,"nat-rdr-address",nat);return originalAddRule(user,transaction,rule);
}
static void updateDiagnostic(NSDictionary *values){
 @synchronized(diagnostic){
  [diagnostic addEntriesFromDictionary:values];diagnostic[@"build"]=@(IHSourcePolicyBuild);diagnostic[@"packageVersion"]=@(IH_BUILD_VERSION);diagnostic[@"sourcePolicyBuild"]=@(IHSourcePolicyBuild);diagnostic[@"ready"]=@(ready);diagnostic[@"familyGuardReady"]=@(familyGuardReady);diagnostic[@"wifiPrefixReady"]=@(IHWiFiPrefixIsReady());diagnostic[@"liveSwitchReady"]=@(ready&&IHWiFiPrefixIsReady()&&familyGuardReady&&liveRATimer!=nil);diagnostic[@"pid"]=@(getpid());diagnostic[@"time"]=@(NSDate.date.timeIntervalSince1970);IHNativeWriteRuntimeJSON(IHSharingHookStatePath,diagnostic);
 }
}
static int forwardingSysctl(int *name,u_int count,void *old,size_t *oldSize,void *value,size_t size){
 if(count==4&&value&&size==sizeof(int)&&*(int*)value==1&&name[0]==CTL_NET&&name[3]==1&&((name[1]==AF_INET&&name[2]==0)||(name[1]==AF_INET6&&name[2]==41))){
  NSDictionary *live=IHLiveRuntime();if(live&&!IHLiveGateAllows(live,name[1])){int zero=0;return originalSysctl(name,count,old,oldSize,&zero,sizeof(zero));}
 }size_t capacity=oldSize?*oldSize:0;int result=originalSysctl(name,count,old,oldSize,value,size);
 if(!result&&!value)IHWiFiPrefixFilter(name,count,old,oldSize,capacity);return result;
}
static int forwardingByName(const char *name,void *old,size_t *oldSize,void *value,size_t size){
 if(name&&value&&size==sizeof(int)&&*(int*)value==1&&(!strcmp(name,"net.inet.ip.forwarding")||!strcmp(name,"net.inet6.ip6.forwarding"))){
  NSDictionary *live=IHLiveRuntime();int family=!strcmp(name,"net.inet.ip.forwarding")?AF_INET:AF_INET6;
  if(live&&!IHLiveGateAllows(live,family)){int zero=0;return originalByName(name,old,oldSize,&zero,sizeof(zero));}
 }

 return originalByName(name,old,oldSize,value,size);
}
// 原生pidfile持有独占锁。进程名、受保护pidfile与锁共同排除PID被复用后误杀。
static pid_t lockedManagedRA(void){
 int fd=open(IHLiveRAPIDPath.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return 0;
 struct stat st={0};char text[40]={0};pid_t pid=0;
 if(!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==0&&st.st_nlink==1&&(st.st_mode&0777)==0600&&st.st_size>0&&st.st_size<sizeof(text)){
  if(flock(fd,LOCK_EX|LOCK_NB)&&errno==EWOULDBLOCK&&read(fd,text,sizeof(text)-1)>0){char *end=NULL;long value=strtol(text,&end,10);while(end&&(*end==' '||*end=='\n'||*end=='\r'))end++;if(end&&!*end&&value>1&&value<=INT_MAX&&IHNativeProcess((pid_t)value,"rtadvd"))pid=(pid_t)value;}
 }close(fd);return pid;
}
static void stopManagedRA(void){
 pid_t pid=managedRAPID?:lockedManagedRA();
 if(pid>1&&((managedRAPID==pid&&IHRAIsOwnedActiveChild(pid)&&IHNativeProcess(pid,"rtadvd"))||lockedManagedRA()==pid)){
  // 通告属于本插件固定ULA会话；停用时不让旧进程向下一会话发送撤回通告。
  kill(pid,SIGKILL);while(waitpid(pid,NULL,0)<0&&errno==EINTR){}
 }
 if(managedRAPID>1)while(waitpid(managedRAPID,NULL,WNOHANG)<0&&errno==EINTR){}
 managedRAPID=0;managedRAConfiguration=nil;unlink(IHLiveRAConfigPath.fileSystemRepresentation);unlink(IHLiveRAPIDPath.fileSystemRepresentation);
}
static void reconcileManagedRA(NSDictionary *raw,NSDictionary *live){
 NSArray *bridges=IHLiveBridgeInventory();
 BOOL requested=[raw[@"liveSwitch"] isEqual:@1]&&[raw[@"enabled"] isEqual:@YES]&&[raw[@"liveRadioRequested"] isEqual:@YES]&&IHLiveIPv6Gateway(raw[@"liveIPv6Prefix"])&&bridges.count;
 if(!requested){if(managedRAPID||lockedManagedRA())stopManagedRA();return;}
 NSString *configuration=IHLiveServiceRAConfiguration(raw,bridges);if(!configuration)return;
 BOOL alive=managedRAPID&&IHRAIsOwnedActiveChild(managedRAPID)&&IHNativeProcess(managedRAPID,"rtadvd");
 if(alive&&[managedRAConfiguration isEqual:configuration])return;
 if(!IHLiveGateAllows(live,AF_INET6)||IHKernelForwarding(AF_INET6)!=1)return;
 if(managedRAPID)stopManagedRA();
 NSData *data=[configuration dataUsingEncoding:NSUTF8StringEncoding];NSString *temporary=[IHLiveRAConfigPath stringByAppendingString:@".tmp"];
 int fd=open(temporary.fileSystemRepresentation,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC,0600);BOOL written=fd>=0;
 if(written){size_t offset=0;while(offset<data.length){ssize_t n=write(fd,(const char*)data.bytes+offset,data.length-offset);if(n<0&&errno==EINTR)continue;if(n<=0){written=NO;break;}offset+=(size_t)n;}if(fchmod(fd,0600))written=NO;close(fd);if(written&&rename(temporary.fileSystemRepresentation,IHLiveRAConfigPath.fileSystemRepresentation))written=NO;}
 if(!written){unlink(temporary.fileSystemRepresentation);updateDiagnostic(@{@"managedRAReady":@NO,@"managedRAError":@"无法保存固定ULA通告配置"});return;}
 posix_spawnattr_t attributes;posix_spawn_file_actions_t actions;int code=posix_spawnattr_init(&attributes);if(code)return;
 code=posix_spawn_file_actions_init(&actions);if(code){posix_spawnattr_destroy(&attributes);return;}
 sigset_t mask;sigemptyset(&mask);posix_spawnattr_setsigmask(&attributes,&mask);posix_spawnattr_setflags(&attributes,POSIX_SPAWN_SETSIGMASK);
 for(int number=0;number<3;number++)posix_spawn_file_actions_addopen(&actions,number,"/dev/null",number?O_WRONLY:O_RDONLY,0);
 NSMutableArray<NSString*> *args=[NSMutableArray arrayWithArray:@[@"rtadvd",@"-c",IHLiveRAConfigPath,@"-p",IHLiveRAPIDPath,@"-f",@"-s"]];
 for(NSDictionary *bridge in bridges)[args addObject:bridge[@"name"]];char **argv=calloc(args.count+1,sizeof(char*));
 if(argv){for(NSUInteger i=0;i<args.count;i++)argv[i]=(char*)args[i].UTF8String;code=originalSpawn(&managedRAPID,"/usr/sbin/rtadvd",&actions,&attributes,argv,environ);free(argv);}else code=ENOMEM;
 posix_spawn_file_actions_destroy(&actions);posix_spawnattr_destroy(&attributes);
 if(!code)managedRAConfiguration=configuration;else managedRAPID=0;
 updateDiagnostic(@{@"managedRAReady":@(code==0),@"managedRAPID":@(managedRAPID),@"managedRAError":code?@(strerror(code)):@""});
}
static void reconcileLiveRA(void){@autoreleasepool{
 NSDictionary *live=IHLiveRuntime(),*raw=IHNativeReadJSON(IHSourceRuntimePath);
 reconcileManagedRA(raw,live);
 if(!managedRAPID&&(![raw[@"enabled"] boolValue]||![raw[@"liveRadioRequested"] boolValue]))dispatch_source_set_timer(liveRATimer,DISPATCH_TIME_FOREVER,DISPATCH_TIME_FOREVER,0);
}}
static int spawnProcess(pid_t *pid,const char *path,const posix_spawn_file_actions_t *actions,const posix_spawnattr_t *attributes,char *const *argv,char *const *environment){@autoreleasepool{
 if(path&&!strcmp(path,"/usr/sbin/rtadvd")&&!IHWiFiPrefixPrepareRA())return EINVAL;
 NSDictionary *live=path&&!strcmp(path,"/usr/sbin/rtadvd")?IHLiveRuntime():nil;
 if(live){
  NSString *text=IHIPv6ReadRA();NSMutableArray *bridges=[NSMutableArray new];
  // 冷启动时SC接口发布可稍晚，原生配置与真实内核接口必须同时指向该桥。
  for(NSDictionary *bridge in IHLiveKernelBridgeInventory(nil))for(NSString *line in [text componentsSeparatedByString:@"\n"])
   if([line hasPrefix:[bridge[@"name"] stringByAppendingString:@":"]]){[bridges addObject:bridge];break;}
  NSString *updated=IHLiveRAConfiguration(text,live,bridges);
  if(!updated||!IHLiveWriteRA(updated))return EINVAL;
  // 固定ULA由无线会话独立持有通告，原生临时进程不作为数据门控的前置条件。
  return originalSpawn(pid,path,actions,attributes,argv,environment);
 }
 NSDictionary *runtime=path&&!strcmp(path,"/usr/sbin/rtadvd")?IHNativeReadJSON(IHSourceRuntimePath):nil;
 if([runtime[@"enabled"] boolValue]&&[runtime[@"source"] isEqual:@"wifi"]&&!IHPrepareIPv6HandoffRA())return EINVAL;
 return originalSpawn(pid,path,actions,attributes,argv,environment);
}}
static Boolean addRule(void *user,uintptr_t position,xpc_object_t rule){
 @autoreleasepool{
  NSDictionary *live=IHLiveRuntime();
  if(live&&rule&&xpc_get_type(rule)==XPC_TYPE_DICTIONARY&&xpc_dictionary_get_uint64(rule,"action")==4&&xpc_dictionary_get_uint64(rule,"family")==AF_INET){
   const char *name=xpc_dictionary_get_string(rule,"interface");xpc_object_t from=xpc_dictionary_get_value(rule,"from");
   const char *source=from&&xpc_get_type(from)==XPC_TYPE_DICTIONARY?xpc_dictionary_get_string(from,"address-number"):NULL;
   if(name&&source&&[@(name) isEqual:live[@"upstream"]]){
    Boolean accepted=originalAddRule(user,position,rule);
    NSMutableArray *prefixes=[NSMutableArray new];
    // 动态接口NAT66先随本轮NAT44一并提交；IPv6开关仅控制转发授权。
    // 冷启动可早于SC发布内桥，须以本次原生规则的精确网关匹配真实内核接口。
    if(accepted)for(NSDictionary *bridge in IHLiveKernelBridgeInventory(nil)){
     if(![bridge[@"natSource"] isEqual:@(source)])continue;
     NSString *prefix=IHLiveIPv6Prefix(live,bridge[@"natSource"]);
     if(!prefix||!addPassIPv6(user,position,live[@"upstream"],bridge[@"name"],prefix)||!addNAT66(user,position,live[@"upstream"],prefix))return false;
     [prefixes addObject:prefix];
    }
    if(accepted)@synchronized(ruleSessions){
     NSString *key=ruleKey(user,position);NSMutableDictionary *entry=[ruleSessions[key] mutableCopy]?:[NSMutableDictionary new];
     if(![entry[@"liveNonce"] isEqual:live[@"liveNonce"]])[entry removeAllObjects];
     entry[@"liveNonce"]=live[@"liveNonce"];entry[@"liveUpstream"]=live[@"upstream"];
     NSMutableSet *sources=[NSMutableSet setWithArray:entry[@"liveSources"]?:@[]];[sources addObject:@(source)];entry[@"liveSources"]=sources.allObjects;ruleSessions[key]=entry;
     NSMutableSet *v6=[NSMutableSet setWithArray:entry[@"livePrefixes"]?:@[]];[v6 addObjectsFromArray:prefixes];entry[@"livePrefixes"]=v6.allObjects;
    }
    return accepted;
   }
  }
  if(live&&rule&&xpc_get_type(rule)==XPC_TYPE_DICTIONARY&&xpc_dictionary_get_uint64(rule,"family")==AF_INET6&&xpc_dictionary_get_uint64(rule,"action")==1){
   const char *name=xpc_dictionary_get_string(rule,"interface");
   for(NSDictionary *bridge in IHLiveKernelBridgeInventory(nil))if(name&&[bridge[@"name"] isEqual:@(name)]){
    Boolean accepted=originalAddRule(user,position,rule);NSString *prefix=IHLiveIPv6Prefix(live,bridge[@"natSource"]);
    if(!accepted||!prefix||!addPassIPv6(user,position,live[@"upstream"],bridge[@"name"],prefix)||!addNAT66(user,position,live[@"upstream"],prefix))return false;
    @synchronized(ruleSessions){NSString *key=ruleKey(user,position);NSMutableDictionary *entry=[ruleSessions[key] mutableCopy]?:[NSMutableDictionary new];
     if(![entry[@"liveNonce"] isEqual:live[@"liveNonce"]])[entry removeAllObjects];entry[@"liveNonce"]=live[@"liveNonce"];entry[@"liveUpstream"]=live[@"upstream"];
     NSMutableSet *values=[NSMutableSet setWithArray:entry[@"livePrefixes"]?:@[]];[values addObject:prefix];entry[@"livePrefixes"]=values.allObjects;ruleSessions[key]=entry;
    }return accepted;
   }
  }
 }
 return originalAddRule(user,position,rule);
}
static Boolean commitRules(void *user,uintptr_t transaction,uintptr_t flags,void *completion){
 Boolean accepted=originalCommit(user,transaction,flags,completion);
 @autoreleasepool{NSDictionary *entry;@synchronized(ruleSessions){NSString *key=ruleKey(user,transaction);entry=ruleSessions[key];[ruleSessions removeObjectForKey:key];}
  NSDictionary *live=IHLiveRuntime();
  if(accepted&&live&&[entry[@"liveNonce"] isEqual:live[@"liveNonce"]]&&[entry[@"liveUpstream"] isEqual:live[@"upstream"]]){
   NSMutableDictionary *values=[NSMutableDictionary new];
   if([entry[@"liveSources"] count]){values[@"nat44Committed"]=@YES;values[@"natSources"]=entry[@"liveSources"];}
   if([entry[@"livePrefixes"] count]){values[@"nat66Committed"]=@YES;values[@"nat66Prefixes"]=entry[@"livePrefixes"];}
   IHLiveRecordState(live,values);
  }
 }return accepted;
}
__attribute__((constructor))static void install(void){@autoreleasepool{
 if(strcmp(NSProcessInfo.processInfo.processName.UTF8String,"misd"))return;
 ruleSessions=[NSMutableDictionary new];diagnostic=[NSMutableDictionary new];
 void(*hook)(void*,void*,void**)=dlsym(RTLD_DEFAULT,"MSHookFunction");if(!hook){void *library=dlopen(IHJailbreakPath(@"/usr/lib/libsubstrate.dylib").fileSystemRepresentation,RTLD_NOW);if(library)hook=dlsym(library,"MSHookFunction");}
 struct{const char *name;void *replacement;void **original;} entries[]={
  {"sysctl",forwardingSysctl,(void**)&originalSysctl},{"sysctlbyname",forwardingByName,(void**)&originalByName},{"posix_spawn",spawnProcess,(void**)&originalSpawn},{"PFUserAddRule",addRule,(void**)&originalAddRule},{"PFUserCommitRules",commitRules,(void**)&originalCommit}};
 ready=hook!=NULL;
 familyGuardReady=hook&&dlsym(RTLD_DEFAULT,"sysctl")&&dlsym(RTLD_DEFAULT,"sysctlbyname");
 NSMutableArray *missing=[NSMutableArray new];if(!hook)[missing addObject:@"MSHookFunction"];
 for(size_t i=0;i<sizeof(entries)/sizeof(entries[0]);i++)if(!dlsym(RTLD_DEFAULT,entries[i].name)){ready=NO;[missing addObject:@(entries[i].name)];}
 // 转发保护和共享事务均按具名符号核对；任一必要能力缺失时拒绝启动。
 if(familyGuardReady)for(size_t i=0;i<sizeof(entries)/sizeof(entries[0]);i++)if(!strcmp(entries[i].name,"sysctl")||!strcmp(entries[i].name,"sysctlbyname")){hook(dlsym(RTLD_DEFAULT,entries[i].name),entries[i].replacement,entries[i].original);if(!*entries[i].original)familyGuardReady=NO;}
 ready=ready&&familyGuardReady;
 if(ready)for(size_t i=0;i<sizeof(entries)/sizeof(entries[0]);i++)if(strcmp(entries[i].name,"sysctl")&&strcmp(entries[i].name,"sysctlbyname")){hook(dlsym(RTLD_DEFAULT,entries[i].name),entries[i].replacement,entries[i].original);if(!*entries[i].original)ready=NO;}
 if(ready){
  ready=IHWiFiPrefixInstall();
  liveRATimer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_queue_create("com.newbie.ioshotspot.live-ra",DISPATCH_QUEUE_SERIAL));
  if(liveRATimer){dispatch_source_set_timer(liveRATimer,DISPATCH_TIME_FOREVER,DISPATCH_TIME_FOREVER,0);dispatch_source_set_event_handler(liveRATimer,^{reconcileLiveRA();});dispatch_resume(liveRATimer);}
  if(liveRATimer){
   stopManagedRA();
   if(notify_register_dispatch("com.newbie.ioshotspot.changed",&livePolicyToken,dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^(int token){dispatch_source_set_timer(liveRATimer,dispatch_time(DISPATCH_TIME_NOW,250*NSEC_PER_MSEC),250*NSEC_PER_MSEC,20*NSEC_PER_MSEC);})!=NOTIFY_STATUS_OK)ready=NO;
  }
 }
 updateDiagnostic(@{@"missingSymbols":missing});
}}
