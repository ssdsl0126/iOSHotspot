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
static void *(*originalCreate)(const char*,const char*,dispatch_queue_t,void*);
static uintptr_t (*originalBegin)(void*);
static void (*originalRelease)(void*,uintptr_t);
static Boolean (*originalDelete)(void*,uintptr_t,void*);
static void (*clearRules)(void*,uintptr_t);
static const char *nativeSharingDomain,*nativeBaseIPv4,*nativeBaseIPv6,*nativeSharedIPv4,*nativeSharedIPv6;
static NSMutableDictionary *ruleSessions,*diagnostic;
// 只保存具名PF接口交付的规则与队列，不保存misd对象或读取其内部字段。
@interface IHNativeRuleTemplate:NSObject
@property(nonatomic,copy) NSString *domain,*anchor,*upstream,*prefix,*nonce,*attemptedNonce;
@property(nonatomic) void *user;
@property(nonatomic) BOOL active;
@property(nonatomic,strong) dispatch_queue_t callbackQueue,workQueue;
@property(nonatomic,strong) NSArray *rules,*bridges;
@end
@implementation IHNativeRuleTemplate @end
static NSMutableDictionary<NSString*,IHNativeRuleTemplate*> *nativeUsers,*nativeTemplates;
static NSMutableDictionary<NSString*,NSMutableArray*> *nativeRules;
static void refreshNativeRules(void);
static dispatch_source_t liveRATimer;
static int livePolicyToken=-1;
static BOOL ready,familyGuardReady;
static pid_t managedRAPID;
static NSString *managedRAConfiguration;
static NSString *ruleKey(void *user,uintptr_t transaction){return [NSString stringWithFormat:@"%p:%llu",user,(unsigned long long)transaction];}
static NSString *userKey(void *user){return [NSString stringWithFormat:@"%p",user];}
static NSString *templateKey(IHNativeRuleTemplate *value){return [value.domain stringByAppendingFormat:@"/%@",value.anchor];}
static const char *nativeAnchorNamed(NSString *name){
 // 规则组由当前系统导出的能力及实际Create调用决定；不同调用路径不依赖系统版本号。
 if(![name isKindOfClass:NSString.class])return NULL;
 const char *anchors[]={nativeBaseIPv4,nativeBaseIPv6,nativeSharedIPv4,nativeSharedIPv6};
 for(size_t index=0;index<sizeof(anchors)/sizeof(anchors[0]);index++)
  if(anchors[index]&&[name isEqual:@(anchors[index])])return anchors[index];
 return NULL;
}
static void *createUser(const char *domain,const char *anchor,dispatch_queue_t queue,void *callback){
 void *user=originalCreate(domain,anchor,queue,callback);
 // 只缓存系统真实创建并经过具名事务入口的热点基础/共享规则组，不创建新anchor。
 if(user&&domain&&anchor&&queue&&!callback&&nativeSharingDomain&&
    !strcmp(domain,nativeSharingDomain)&&nativeAnchorNamed(@(anchor))){
  IHNativeRuleTemplate *value=[IHNativeRuleTemplate new];value.domain=@(domain);value.anchor=@(anchor);value.callbackQueue=queue;value.user=user;value.active=YES;
  @synchronized(nativeUsers){nativeUsers[userKey(user)]=value;}
 }
 return user;
}
static uintptr_t beginRules(void *user){
 uintptr_t transaction=originalBegin(user);
 @synchronized(nativeUsers){IHNativeRuleTemplate *value=nativeUsers[userKey(user)];if(value){
  value.workQueue=dispatch_get_current_queue();nativeRules[ruleKey(user,transaction)]=[NSMutableArray new];
 }}return transaction;
}
static void releaseUser(void *user,uintptr_t flags){
 @synchronized(nativeUsers){nativeUsers[userKey(user)].active=NO;nativeUsers[userKey(user)].user=NULL;[nativeUsers removeObjectForKey:userKey(user)];
  NSString *prefix=[userKey(user) stringByAppendingString:@":"];
  for(NSString *key in nativeRules.allKeys)if([key hasPrefix:prefix])[nativeRules removeObjectForKey:key];
 }originalRelease(user,flags);
}
static Boolean deleteRules(void *user,uintptr_t flags,void *completion){
 @synchronized(nativeUsers){IHNativeRuleTemplate *value=nativeUsers[userKey(user)];if(value)[nativeTemplates removeObjectForKey:templateKey(value)];}
 return originalDelete(user,flags,completion);
}
static BOOL addPassIPv6(void *user,uintptr_t transaction,NSString *upstream,NSString *bridge,NSString *prefix){
 xpc_object_t rule=xpc_dictionary_create(NULL,NULL,0),from=xpc_dictionary_create(NULL,NULL,0),to=xpc_dictionary_create(NULL,NULL,0);if(!rule||!from||!to)return NO;
 xpc_dictionary_set_uint64(rule,"action",0);xpc_dictionary_set_uint64(rule,"direction",1);xpc_dictionary_set_uint64(rule,"family",AF_INET6);xpc_dictionary_set_uint64(rule,"state",1);
 xpc_dictionary_set_uint64(rule,"rtableid",if_nametoindex(upstream.UTF8String));xpc_dictionary_set_string(rule,"interface",bridge.UTF8String);
 xpc_dictionary_set_string(from,"address-number",prefix.UTF8String);xpc_dictionary_set_string(to,"address-label","any");xpc_dictionary_set_value(rule,"from",from);xpc_dictionary_set_value(rule,"to",to);
 return originalAddRule(user,transaction,rule);
}
static BOOL addNAT66(void *user,uintptr_t transaction,NSDictionary *live,NSString *prefix){
 // 沿用系统PF事务及原生NAT字典，不创建额外anchor、不改misd内存或私有对象。
 NSArray *parts=[prefix componentsSeparatedByString:@"/"];struct in6_addr address={0};
 if(parts.count!=2||![parts[1] isEqual:@"64"]||inet_pton(AF_INET6,[parts[0] UTF8String],&address)!=1||address.s6_addr[0]!=0xfd)return NO;
 if(![live[@"liveIPv6Ready"] boolValue])return YES;
 NSString *upstream=live[@"upstream"],*source=live[@"liveNAT66Address"];
 if(!IHNAT66AddressAssigned(upstream,source))return NO;
 xpc_object_t rule=xpc_dictionary_create(NULL,NULL,0),from=xpc_dictionary_create(NULL,NULL,0),nat=xpc_dictionary_create(NULL,NULL,0);
 if(!rule||!from||!nat)return NO;
 xpc_dictionary_set_uint64(rule,"action",4);xpc_dictionary_set_string(rule,"interface",upstream.UTF8String);xpc_dictionary_set_uint64(rule,"family",AF_INET6);
 xpc_dictionary_set_uint64(rule,"extfilter",3);xpc_dictionary_set_uint64(rule,"extmap",3);
 xpc_dictionary_set_string(from,"address-number",prefix.UTF8String);xpc_dictionary_set_value(rule,"from",from);
 // PF动态接口池会排除临时地址；使用当前代次中由内核选择并确认仍属于上游的源地址。
 xpc_dictionary_set_string(nat,"address-number",source.UTF8String);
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
  @synchronized(nativeUsers){NSMutableArray *rules=nativeRules[ruleKey(user,position)];
   if(rules&&rule&&rules.count<256){xpc_object_t copy=xpc_copy(rule);if(copy)[rules addObject:(id)copy];}
  }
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
     if(!prefix||!addPassIPv6(user,position,live[@"upstream"],bridge[@"name"],prefix)||!addNAT66(user,position,live,prefix))return false;
     if([live[@"liveIPv6Ready"] boolValue])[prefixes addObject:prefix];
    }
    if(accepted)@synchronized(ruleSessions){
     NSString *key=ruleKey(user,position);NSMutableDictionary *entry=[ruleSessions[key] mutableCopy]?:[NSMutableDictionary new];
     if(![entry[@"liveNonce"] isEqual:live[@"liveNonce"]])[entry removeAllObjects];
     entry[@"liveNonce"]=live[@"liveNonce"];entry[@"liveUpstream"]=live[@"upstream"];
     entry[@"nat66Address"]=live[@"liveNAT66Address"]?:@"";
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
    if(!accepted||!prefix||!addPassIPv6(user,position,live[@"upstream"],bridge[@"name"],prefix)||!addNAT66(user,position,live,prefix))return false;
    @synchronized(ruleSessions){NSString *key=ruleKey(user,position);NSMutableDictionary *entry=[ruleSessions[key] mutableCopy]?:[NSMutableDictionary new];
     if(![entry[@"liveNonce"] isEqual:live[@"liveNonce"]])[entry removeAllObjects];entry[@"liveNonce"]=live[@"liveNonce"];entry[@"liveUpstream"]=live[@"upstream"];
     entry[@"nat66Address"]=live[@"liveNAT66Address"]?:@"";
     NSMutableSet *values=[NSMutableSet setWithArray:entry[@"livePrefixes"]?:@[]];if([live[@"liveIPv6Ready"] boolValue])[values addObject:prefix];entry[@"livePrefixes"]=values.allObjects;ruleSessions[key]=entry;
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
   if([entry[@"livePrefixes"] count]&&[entry[@"nat66Address"] isEqual:live[@"liveNAT66Address"]]){values[@"nat66Committed"]=@YES;values[@"nat66Prefixes"]=entry[@"livePrefixes"];values[@"nat66Address"]=entry[@"nat66Address"];}
   IHLiveRecordState(live,values);
  }
  @synchronized(nativeUsers){
   IHNativeRuleTemplate *value=nativeUsers[userKey(user)];NSArray *rules=[nativeRules[ruleKey(user,transaction)] copy];
   [nativeRules removeObjectForKey:ruleKey(user,transaction)];
   if(accepted&&value&&rules.count&&live&&[entry[@"liveNonce"] isEqual:live[@"liveNonce"]]){
    value.rules=rules;value.upstream=live[@"upstream"];value.prefix=live[@"liveIPv6Prefix"];value.nonce=live[@"liveNonce"];
    value.bridges=IHLiveKernelBridgeInventory(nil);nativeTemplates[templateKey(value)]=value;
   }
  }
 }return accepted;
}
static BOOL nativeTemplateMatches(IHNativeRuleTemplate *value,NSDictionary *live,NSArray *bridges){
 return value.rules.count&&value.workQueue&&value.callbackQueue&&[value.upstream isEqual:live[@"upstream"]]&&
  [value.prefix isEqual:live[@"liveIPv6Prefix"]]&&[[NSSet setWithArray:value.bridges] isEqual:[NSSet setWithArray:bridges]];
}
static BOOL replayNativeRules(IHNativeRuleTemplate *value,NSDictionary *live){
 // 相同出口的地址变化不会使系统回调自动重建PF，因此重放刚才真实提交的原生规则。
 // 新事务重新进入相同addRule/commitRules入口，按本轮地址补充NAT并记录真实提交回执。
 // PF仍持有该规则组的句柄时，创建第二个同组句柄会失败。复用公开API返回的未释放句柄，
 // 在原工作队列及生命周期锁内完成事务；不读取句柄内部布局。释放后才重新创建。
 @synchronized(nativeUsers){
 BOOL borrowed=value.active&&value.user&&nativeUsers[userKey(value.user)]==value;
 // 保留系统导出的规则域/组常量引用，不能用NSString重新生成的字符串代替原生参数。
 const char *anchor=nativeAnchorNamed(value.anchor);
 if(!anchor||![value.domain isEqual:@(nativeSharingDomain)])return NO;
 void *user=borrowed?value.user:createUser(nativeSharingDomain,anchor,value.callbackQueue,NULL);
 if(!user){if(diagnostic)updateDiagnostic(@{@"nativeRefreshFailureStage":@"create"});return NO;}
 // 原生调用方不将0解释为失败；事务标识0同样必须交给AddRule/CommitRules校验。
 uintptr_t transaction=beginRules(user);BOOL okay=YES;
 NSString *stage=@"add";for(id rule in value.rules)if(okay)okay=addRule(user,transaction,(xpc_object_t)rule);
 NSDictionary *current=IHLiveRuntime();
 if(![current[@"liveNonce"] isEqual:live[@"liveNonce"]]||!IHLiveIdentityReady(current)){okay=NO;stage=@"identity";}
 if(okay){stage=@"commit";okay=commitRules(user,transaction,0,NULL);}else clearRules(user,transaction);
 if(!okay&&diagnostic)updateDiagnostic(@{@"nativeRefreshFailureStage":stage,@"nativeRefreshErrno":@(errno)});
 if(!borrowed)releaseUser(user,0);return okay;
 }
}
static void refreshNativeRules(void){@autoreleasepool{
 NSDictionary *live=IHLiveRuntime();if(!live)return;
 NSMutableArray *values=[NSMutableArray new];
 @synchronized(nativeUsers){for(IHNativeRuleTemplate *value in nativeTemplates.allValues)
  if(![value.nonce isEqual:live[@"liveNonce"]]&&![value.attemptedNonce isEqual:live[@"liveNonce"]])[values addObject:value];}
 // 常规状态通知在此返回，不重复查询内核路由和接口；只有新代次才准备重建规则。
 if(!values.count||!IHLiveIdentityReady(live))return;
 NSArray *bridges=IHLiveKernelBridgeInventory(nil);
 for(IHNativeRuleTemplate *value in values){
  if(!nativeTemplateMatches(value,live,bridges))continue;
  @synchronized(nativeUsers){
   if([value.nonce isEqual:live[@"liveNonce"]]||[value.attemptedNonce isEqual:live[@"liveNonce"]])continue;
   value.attemptedNonce=live[@"liveNonce"];
  }
  dispatch_async(value.workQueue,^{@autoreleasepool{
   NSDictionary *current=IHLiveRuntime();
   @synchronized(nativeUsers){if(nativeTemplates[templateKey(value)]!=value)return;}
   if(![current[@"liveNonce"] isEqual:live[@"liveNonce"]]||!IHLiveIdentityReady(current)||
      !nativeTemplateMatches(value,current,IHLiveKernelBridgeInventory(nil)))return;
   BOOL okay=replayNativeRules(value,current);
   updateDiagnostic(@{@"sameInterfaceNATRefreshReady":@(okay),@"sameInterfaceNATRefreshNonce":current[@"liveNonce"],@"sameInterfaceNATRefreshAnchor":value.anchor});
  }});
 }
}}
__attribute__((constructor))static void install(void){@autoreleasepool{
 if(strcmp(NSProcessInfo.processInfo.processName.UTF8String,"misd"))return;
 ruleSessions=[NSMutableDictionary new];diagnostic=[NSMutableDictionary new];
 nativeUsers=[NSMutableDictionary new];nativeRules=[NSMutableDictionary new];nativeTemplates=[NSMutableDictionary new];
 clearRules=dlsym(RTLD_DEFAULT,"PFUserClearRules");
 const char **domain=dlsym(RTLD_DEFAULT,"kPFInternetSharing"),**base4=dlsym(RTLD_DEFAULT,"kPFBase_v4"),**base6=dlsym(RTLD_DEFAULT,"kPFBase_v6");
 const char **shared4=dlsym(RTLD_DEFAULT,"kPFShared_v4"),**shared6=dlsym(RTLD_DEFAULT,"kPFShared_v6");
 nativeSharingDomain=domain?*domain:NULL;nativeBaseIPv4=base4?*base4:NULL;nativeBaseIPv6=base6?*base6:NULL;
 nativeSharedIPv4=shared4?*shared4:NULL;nativeSharedIPv6=shared6?*shared6:NULL;
 void(*hook)(void*,void*,void**)=dlsym(RTLD_DEFAULT,"MSHookFunction");if(!hook){void *library=dlopen(IHJailbreakPath(@"/usr/lib/libsubstrate.dylib").fileSystemRepresentation,RTLD_NOW);if(library)hook=dlsym(library,"MSHookFunction");}
 struct{const char *name;void *replacement;void **original;} entries[]={
  {"sysctl",forwardingSysctl,(void**)&originalSysctl},{"sysctlbyname",forwardingByName,(void**)&originalByName},{"posix_spawn",spawnProcess,(void**)&originalSpawn},
  {"PFUserCreate",createUser,(void**)&originalCreate},{"PFUserBeginRules",beginRules,(void**)&originalBegin},{"PFUserRelease",releaseUser,(void**)&originalRelease},{"PFUserDeleteRules",deleteRules,(void**)&originalDelete},
  {"PFUserAddRule",addRule,(void**)&originalAddRule},{"PFUserCommitRules",commitRules,(void**)&originalCommit}};
 ready=hook!=NULL;
 familyGuardReady=hook&&dlsym(RTLD_DEFAULT,"sysctl")&&dlsym(RTLD_DEFAULT,"sysctlbyname");
 NSMutableArray *missing=[NSMutableArray new];if(!hook)[missing addObject:@"MSHookFunction"];
 for(size_t i=0;i<sizeof(entries)/sizeof(entries[0]);i++)if(!dlsym(RTLD_DEFAULT,entries[i].name)){ready=NO;[missing addObject:@(entries[i].name)];}
 // 转发保护和共享事务均按具名符号核对；任一必要能力缺失时拒绝启动。
 if(familyGuardReady)for(size_t i=0;i<sizeof(entries)/sizeof(entries[0]);i++)if(!strcmp(entries[i].name,"sysctl")||!strcmp(entries[i].name,"sysctlbyname")){hook(dlsym(RTLD_DEFAULT,entries[i].name),entries[i].replacement,entries[i].original);if(!*entries[i].original)familyGuardReady=NO;}
 ready=ready&&familyGuardReady&&clearRules&&nativeSharingDomain&&
  (nativeBaseIPv4||nativeSharedIPv4)&&(nativeBaseIPv6||nativeSharedIPv6);
 if(ready)for(size_t i=0;i<sizeof(entries)/sizeof(entries[0]);i++)if(strcmp(entries[i].name,"sysctl")&&strcmp(entries[i].name,"sysctlbyname")){hook(dlsym(RTLD_DEFAULT,entries[i].name),entries[i].replacement,entries[i].original);if(!*entries[i].original)ready=NO;}
 if(ready){
  ready=IHWiFiPrefixInstall();
  liveRATimer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_queue_create("com.newbie.ioshotspot.live-ra",DISPATCH_QUEUE_SERIAL));
  if(liveRATimer){dispatch_source_set_timer(liveRATimer,DISPATCH_TIME_FOREVER,DISPATCH_TIME_FOREVER,0);dispatch_source_set_event_handler(liveRATimer,^{reconcileLiveRA();});dispatch_resume(liveRATimer);}
  if(liveRATimer){
   stopManagedRA();
   if(notify_register_dispatch("com.newbie.ioshotspot.changed",&livePolicyToken,dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^(int token){refreshNativeRules();dispatch_source_set_timer(liveRATimer,dispatch_time(DISPATCH_TIME_NOW,250*NSEC_PER_MSEC),250*NSEC_PER_MSEC,20*NSEC_PER_MSEC);})!=NOTIFY_STATUS_OK)ready=NO;
  }
 }
 updateDiagnostic(@{@"missingSymbols":missing});
}}
