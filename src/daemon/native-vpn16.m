#import "IHNetwork.h"
#import "../common/IHNamedVPN16.h"
#import "../common/IHVPNStartup.h"
#import "../common/IHIPv6Handoff.h"
#include <notify.h>
#include <arpa/inet.h>
#include <os/lock.h>
#include <time.h>

static os_unfair_lock stateLock=OS_UNFAIR_LOCK_INIT,controlLock=OS_UNFAIR_LOCK_INIT;
static IHNetwork *radio;
static NSDictionary *session;
static NSString *prefix,*bridgeName,*failure;
static NSArray<NSString*> *bridgeNames;
static NSMutableArray<NSDictionary*> *ipv6Aliases;
static BOOL journal(void);
static double startupAt,radioRequestedAt,radioReturnedAt,readyAt,raGateReadySince;
static double monotonicTime(void){struct timespec value;clock_gettime(CLOCK_MONOTONIC,&value);return value.tv_sec+value.tv_nsec/1e9;}
static NSDictionary *currentSession(void){os_unfair_lock_lock(&stateLock);NSDictionary *value=session;os_unfair_lock_unlock(&stateLock);return value;}
static NSString *currentFailure(void){os_unfair_lock_lock(&stateLock);NSString *value=failure;os_unfair_lock_unlock(&stateLock);return value;}
static void setFailure(NSString *value){os_unfair_lock_lock(&stateLock);failure=[value copy];os_unfair_lock_unlock(&stateLock);}
static void setFailureIfEmpty(NSString *value){os_unfair_lock_lock(&stateLock);if(!failure.length)failure=[value copy];os_unfair_lock_unlock(&stateLock);}
static BOOL ensureIPv6Gateways(void){
 NSDictionary *current=currentSession();
 for(NSString *name in IH16SessionBridges(current)){
  NSString *bridgePrefix=IH16BridgePrefix(current,name);NSArray *parts=[bridgePrefix componentsSeparatedByString:@"/"];struct in6_addr address={0};
  if(parts.count!=2||inet_pton(AF_INET6,[parts[0] UTF8String],&address)!=1)return NO;address.s6_addr[15]=1;
  char text[INET6_ADDRSTRLEN];if(!inet_ntop(AF_INET6,&address,text,sizeof(text)))return NO;NSString *gateway=@(text);
  if(IH16HasIPv6Address(name,gateway))continue;
  NSDictionary *entry=@{@"interface":name,@"index":@(if_nametoindex(name.UTF8String)),@"address":gateway};
  os_unfair_lock_lock(&stateLock);if(![ipv6Aliases containsObject:entry])[ipv6Aliases addObject:entry];os_unfair_lock_unlock(&stateLock);
  if(!journal()||!IHNativeIfconfig(@[name,@"inet6",gateway,@"prefixlen",@"64",@"alias"],NULL))return NO;
 }
 return YES;
}
static dispatch_queue_t watchQueue;
static dispatch_source_t routeSource,ownerTimer,termSource,intSource;
static dispatch_semaphore_t ended,readinessWake;
static int readinessToken=-1;
static SCDynamicStoreRef store,controlStore;
static int routeFD=-1,baseline4,baseline6;
static _Atomic bool ending=false,gateOpen=false,controlActive=false,userStopRequested=false;
static NSDate *startedAt,*pausedAt;
static BOOL started;
static NSUInteger startupRetries;
static NSUInteger forwardingRepairs;
static NSTimeInterval forwardingRepairedAt;
static NSDictionary *authorizationFailure,*validationFailure;
static SCDynamicStoreRef(*createStore)(CFAllocatorRef,CFStringRef,SCDynamicStoreCallBack,SCDynamicStoreContext*);
static Boolean(*setKeys)(SCDynamicStoreRef,CFArrayRef,CFArrayRef),(*setQueue)(SCDynamicStoreRef,dispatch_queue_t);
static Boolean(*addTemporary)(SCDynamicStoreRef,CFStringRef,CFPropertyListRef),(*setValue)(SCDynamicStoreRef,CFStringRef,CFPropertyListRef),(*removeValue)(SCDynamicStoreRef,CFStringRef);
static void loadSCFunctions(void){
 static dispatch_once_t once;
 dispatch_once(&once,^{
  createStore=dlsym(RTLD_DEFAULT,"SCDynamicStoreCreate");setKeys=dlsym(RTLD_DEFAULT,"SCDynamicStoreSetNotificationKeys");setQueue=dlsym(RTLD_DEFAULT,"SCDynamicStoreSetDispatchQueue");
  addTemporary=dlsym(RTLD_DEFAULT,"SCDynamicStoreAddTemporaryValue");setValue=dlsym(RTLD_DEFAULT,"SCDynamicStoreSetValue");removeValue=dlsym(RTLD_DEFAULT,"SCDynamicStoreRemoveValue");
 });
}

static void blockForwarding(void){IHNativeSetForwarding(AF_INET,0);IHNativeSetForwarding(AF_INET6,0);atomic_store(&gateOpen,false);os_unfair_lock_lock(&stateLock);raGateReadySince=0;os_unfair_lock_unlock(&stateLock);}
static BOOL ownerValid(void){
 NSDictionary *current=currentSession();
 NSDictionary *readFailure=nil,*runtime=IHNativeReadJSONChecked(IHSourceRuntimePath,&readFailure);
 BOOL parent=IHNativeProcess([current[@"parentPID"] intValue],"ioshotspotd");
 BOOL valid=!atomic_load(&ending)&&parent&&[runtime[@"enabled"] boolValue]&&[runtime[@"source"] isEqual:@"vpn"]&&[runtime[@"nativeSession"] isEqual:current[@"nonce"]]&&IHNativeIPv6Enabled(runtime)==IHNativeIPv6Enabled(current);
 if(!valid&&!atomic_load(&ending)){
  NSDictionary *details=@{@"parentAlive":@(parent),@"runtimeRead":@(runtime!=nil),@"readFailure":readFailure?:@{},@"enabled":runtime[@"enabled"]?:@NO,@"source":runtime[@"source"]?:@"",@"runtimeNonce":runtime[@"nativeSession"]?:@"",@"sessionNonce":current[@"nonce"]?:@"",@"runtimeIPv6":@(IHNativeIPv6Enabled(runtime)),@"sessionIPv6":@(IHNativeIPv6Enabled(current))};
  os_unfair_lock_lock(&stateLock);authorizationFailure=details;os_unfair_lock_unlock(&stateLock);
 }
 return valid;
}
static BOOL validVPN(void){
 NSDictionary *current=currentSession();
 BOOL ipv6=IHNativeIPv6Enabled(current);if(!ownerValid())return NO;
 BOOL identity=IH16VPNIdentityMatches(current[@"binding"],ipv6);
 BOOL routes=identity&&IH16VPNRoutesMatch(current[@"binding"],ipv6);
 if(!routes){
  NSDictionary *details=@{@"time":@(NSDate.date.timeIntervalSince1970),@"identity":@(identity),@"expected":current[@"binding"],@"actual":IHNativeEntities(current[@"binding"]),@"currentBinding":IHKernelVPNBinding(),@"route4a":@(IHKernelRouteIndex(AF_INET,"1.1.1.1")),@"route4b":@(IHKernelRouteIndex(AF_INET,"200.1.1.1")),@"route6":@(IHKernelRouteIndex(AF_INET6,"2600:1901:0:13e0::"))};
  os_unfair_lock_lock(&stateLock);validationFailure=details;os_unfair_lock_unlock(&stateLock);
 }
 return routes;
}
static NSDictionary *controlValueForSession(NSDictionary *current,BOOL active){
 NSDictionary *entity=current[@"entities"][[NSString stringWithFormat:@"State:/Network/Service/%@/IPv6",current[@"binding"][@"serviceID"]]];
 return @{@"version":@1,@"backend":IH16Backend,@"active":@(active),@"vpnIPv6":@(IHNativeIPv6Enabled(current)),@"nonce":current[@"nonce"],@"time":@(NSDate.date.timeIntervalSince1970),@"interface":current[@"binding"][@"interface"],@"interfaceIndex":current[@"binding"][@"interfaceIndex"],@"addresses":entity[@"Addresses"]?:@[],@"prefixes":entity[@"PrefixLength"]?:@[]};
}
static BOOL publish(NSString *phase,BOOL radioReady){
 os_unfair_lock_lock(&stateLock);
 NSDictionary *current=session,*authFail=authorizationFailure,*valFail=validationFailure;
 NSString *bName=bridgeName?:@"",*pfx=prefix?:@"",*fail=failure?:@"";
 NSArray *bNames=bridgeNames?:@[];
 double tStart=startupAt,tReq=radioRequestedAt,tRet=radioReturnedAt,tReady=readyAt;
 NSUInteger retries=startupRetries,repairs=forwardingRepairs;
 NSTimeInterval repairedAt=forwardingRepairedAt;
 os_unfair_lock_unlock(&stateLock);
 NSDictionary *value=@{@"backend":IH16Backend,@"phase":phase,@"pid":@(getpid()),@"parentPID":current[@"parentPID"],@"nonce":current[@"nonce"],@"radioReady":@(radioReady),@"gateOpen":@(atomic_load(&gateOpen)),@"vpnIPv6":@(IHNativeIPv6Enabled(current)),@"bridge":bName,@"bridges":bNames,@"bridgeIndex":@(bName.length?if_nametoindex(bName.UTF8String):0),@"prefix":pfx,@"moves":@[],@"error":fail,@"time":@(NSDate.date.timeIntervalSince1970)};
 NSMutableDictionary *record=[value mutableCopy];record[@"startupTimingMs"]=@{@"initialization":@(tReq>0?(tReq-tStart)*1000:0),@"radioRequest":@(tRet>0?(tRet-tReq)*1000:0),@"ready":@(tReady>0?(tReady-tStart)*1000:0)};
 record[@"startupAttempts"]=@(retries+1);if(authFail)record[@"authorizationFailure"]=authFail;if(valFail)record[@"validationFailure"]=valFail;
 record[@"forwardingRepairs"]=@(repairs);record[@"forwardingRepairedAt"]=@(repairedAt);
 record[@"kernelForwarding4"]=@(IHKernelForwarding(AF_INET));record[@"kernelForwarding6"]=@(IHKernelForwarding(AF_INET6));
 BOOL okay=IHNativeWriteRuntimeJSON(IHNativeStatePath,record);
 BOOL active=atomic_load(&controlActive)&&ownerValid();
 os_unfair_lock_lock(&controlLock);
 if(controlStore&&setValue)okay=setValue(controlStore,(__bridge CFStringRef)IH16ControlKey,(__bridge CFDictionaryRef)controlValueForSession(current,active))&&okay;
 os_unfair_lock_unlock(&controlLock);
 notify_post(IHNativeNotification);return okay;
}
static void releaseHeldRA(void){
 // 门控第一次打开后SC仍可能重发VPN配置。持续稳定一秒再放行，
 // 避免rtadvd在短暂的forwarding=0窗口启动并永久退出。
 // 清理阶段必须直接解除挂起，让原生SIGTERM处理能够完成。
 if(!atomic_load(&ending)){
  BOOL ready=atomic_load(&gateOpen)&&validVPN()&&IHKernelForwarding(AF_INET)==1&&IHKernelForwarding(AF_INET6)==1;
  os_unfair_lock_lock(&stateLock);BOOL settled=IHVPNRAStartupSettled(&raGateReadySince,monotonicTime(),ready);os_unfair_lock_unlock(&stateLock);
  if(!settled)return;
 }
 NSDictionary *current=currentSession();
 NSDictionary *diagnostic=IHNativeReadJSON(IH16MisdState);if(![diagnostic[@"nonce"] isEqual:current[@"nonce"]])return;
 for(NSNumber *pid in diagnostic[@"heldRA"])if(IHNativeProcess(pid.intValue,"rtadvd"))kill(pid.intValue,SIGCONT);
}
static void requestStop(NSString *reason){
 if(!reason.length)atomic_store(&userStopRequested,true);
 if(atomic_exchange(&ending,true))return;
 if(reason.length)setFailure(reason);
 atomic_store(&controlActive,false);blockForwarding();
 NSDictionary *current=currentSession();
 os_unfair_lock_lock(&controlLock);
 if(controlStore&&setValue)setValue(controlStore,(__bridge CFStringRef)IH16ControlKey,(__bridge CFDictionaryRef)controlValueForSession(current,NO));
 os_unfair_lock_unlock(&controlLock);
 dispatch_semaphore_signal(readinessWake);
 dispatch_semaphore_signal(ended);
}
static void checkVPN(void){
 if(atomic_load(&ending))return;
 NSDictionary *current=currentSession();
 BOOL ipv6=IHNativeIPv6Enabled(current);
 if(!ipv6&&IHKernelForwarding(AF_INET6)!=0){requestStop(@"IPv6转发状态异常，已阻断共享。");return;}
 os_unfair_lock_lock(&stateLock);BOOL isStarted=started;NSDate *sAt=startedAt,*pAt=pausedAt;os_unfair_lock_unlock(&stateLock);
 if(validVPN()){
  if(isStarted&&ipv6&&!ensureIPv6Gateways()){requestStop(@"无法维护本轮IPv6网关，已关闭共享。");return;}
  int actual4=IHKernelForwarding(AF_INET),actual6=IHKernelForwarding(AF_INET6);
  if(actual4<0||actual6<0){requestStop(@"无法读取内核转发状态，已关闭共享。");return;}
  // 系统的迟到清理也会写转发开关，不能只依赖本进程的暂停标记。
  // 仅已启动且完整授权、地址及路由校验通过的本轮会话允许恢复。
  BOOL drift=actual4!=1||actual6!=(ipv6?1:0);
  if(isStarted&&(pAt||drift||!atomic_load(&gateOpen))){
   if(atomic_load(&ending)||!ownerValid())return;
   os_unfair_lock_lock(&stateLock);raGateReadySince=0;os_unfair_lock_unlock(&stateLock);
   if(IHNativeSetForwarding(AF_INET,1)||IHNativeSetForwarding(AF_INET6,ipv6?1:0)){requestStop(@"无法恢复本会话的内核转发门控。");return;}
   if(IHKernelForwarding(AF_INET)!=1||IHKernelForwarding(AF_INET6)!=(ipv6?1:0)){requestStop(@"内核转发恢复后的读回不匹配，已关闭共享。");return;}
   atomic_store(&gateOpen,true);
   os_unfair_lock_lock(&stateLock);pausedAt=nil;if(drift&&!pAt){forwardingRepairs++;forwardingRepairedAt=NSDate.date.timeIntervalSince1970;}os_unfair_lock_unlock(&stateLock);
   if(!publish(@"running",YES)){requestStop(@"无法保存VPN转发状态，已关闭共享。");return;}
  }
  // 每秒兜底检查也负责放行已稳定的RA，不依赖恰好收到一次就绪事件。
  if(isStarted&&ipv6)releaseHeldRA();
  return;
 }
 blockForwarding();
 BOOL owner=ownerValid();unsigned actualIndex=if_nametoindex([current[@"binding"][@"interface"] UTF8String]);
 if(!owner||actualIndex!=[current[@"binding"][@"interfaceIndex"] unsignedIntValue]){
  if(owner){os_unfair_lock_lock(&stateLock);authorizationFailure=@{@"check":@"interfaceIndex",@"actual":@(actualIndex),@"expected":current[@"binding"][@"interfaceIndex"]};os_unfair_lock_unlock(&stateLock);}
  requestStop(@"VPN已断开或共享授权失效，已阻断转发并关闭热点。");return;
 }
 if(!sAt||([NSDate.date timeIntervalSinceDate:sAt]<20&&!isStarted))return;
 if(!pAt){os_unfair_lock_lock(&stateLock);pausedAt=NSDate.date;os_unfair_lock_unlock(&stateLock);publish(@"paused",YES);}
 // 同一授权、同一隧道的配置重发只暂停转发，保留无线连接。
 // SC/路由事件及唯一的每秒检查负责恢复，避免每次事件递归排队形成轮询风暴。
 // 恢复仍走上面的完整身份与路由检查；授权撤回或接口变化仍立即退出。
}
static void changed(SCDynamicStoreRef value,CFArrayRef keys,void *context){checkVPN();}
static BOOL watchVPN(void){
 loadSCFunctions();
 if(!createStore||!setKeys||!setQueue)return NO;
 store=createStore(NULL,CFSTR("iOSHotspotNamed16"),changed,NULL);
 // 就绪事件立即唤醒启动检查，门控已打开时同步补放挂起的rtadvd。
 if(notify_register_dispatch(IH16ReadyNotification,&readinessToken,watchQueue,^(int token){
  if(atomic_load(&gateOpen)&&IHNativeIPv6Enabled(currentSession()))releaseHeldRA();
  dispatch_semaphore_signal(readinessWake);
 })!=NOTIFY_STATUS_OK)readinessToken=-1;
 NSDictionary *current=currentSession();
 NSMutableArray *keys=[[current[@"entities"] allKeys] mutableCopy];for(NSString *family in @[@"IPv4",@"IPv6"]){[keys addObject:[NSString stringWithFormat:@"State:/Network/Interface/%@/%@",current[@"binding"][@"interface"],family]];[keys addObject:[@"State:/Network/Global/" stringByAppendingString:family]];}
 if(!store||!setKeys(store,(__bridge CFArrayRef)keys,NULL)||!setQueue(store,watchQueue))return NO;
 routeFD=socket(PF_ROUTE,SOCK_RAW,0);if(routeFD<0||fcntl(routeFD,F_SETFL,O_NONBLOCK))return NO;
 routeSource=dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,routeFD,0,watchQueue);
 dispatch_source_set_event_handler(routeSource,^{
  uint8_t bytes[8192];ssize_t count;BOOL relevant=NO;
  while((count=read(routeFD,bytes,sizeof(bytes)))>0)for(size_t offset=0;offset+4<=(size_t)count;){uint16_t size;memcpy(&size,bytes+offset,2);if(size<4||size>(size_t)count-offset)break;
   if(bytes[offset+2]==5&&bytes[offset+3]!=4)relevant=YES;offset+=size;}
  if(relevant)checkVPN();
 });dispatch_resume(routeSource);
 // 路由/SC事件立即门控，活动期间每秒仅做父服务与授权的兜底检查。
 ownerTimer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,watchQueue);dispatch_source_set_timer(ownerTimer,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),NSEC_PER_SEC,NSEC_PER_SEC/10);
 dispatch_source_set_event_handler(ownerTimer,^{checkVPN();});dispatch_resume(ownerTimer);return YES;
}
static BOOL serveControl(void){
 loadSCFunctions();
 if(!createStore||!addTemporary||!setValue||!removeValue)return NO;
 NSDictionary *current=currentSession();
 os_unfair_lock_lock(&controlLock);
 controlStore=createStore(NULL,CFSTR("iOSHotspotNamed16Control"),NULL,NULL);
 BOOL ok=controlStore&&addTemporary(controlStore,(__bridge CFStringRef)IH16ControlKey,(__bridge CFDictionaryRef)controlValueForSession(current,NO));
 os_unfair_lock_unlock(&controlLock);
 return ok;
}
static BOOL setRadio(BOOL on){__block BOOL okay=NO;dispatch_sync(dispatch_get_main_queue(),^{NSError *error=nil;okay=[radio setHotspot:on error:&error];if(!okay&&!atomic_load(&userStopRequested))setFailure(error.localizedDescription);});return okay;}
static BOOL journal(void){
 os_unfair_lock_lock(&stateLock);
 NSDictionary *current=session;NSString *bName=bridgeName?:@"";NSArray *aliases=ipv6Aliases?[ipv6Aliases copy]:@[];
 os_unfair_lock_unlock(&stateLock);
 return IHNativeWriteJSON(IHNativeJournalPath,@{@"backend":IH16Backend,@"pid":@(getpid()),@"parentPID":current[@"parentPID"],@"nonce":current[@"nonce"],@"baseline4":@(baseline4),@"baseline6":@(baseline6),@"bridge":bName,@"ipv6Aliases":aliases,@"moves":@[]});
}
static void cleanup(void){
 IHRecordIPv6Prefixes();
 double deadline=IHMonotonicTime()+IHVPNCleanupTimeout;
 atomic_store(&controlActive,false);blockForwarding();publish(@"stopping",NO);
 // 先解除本会话的启动挂起，确保系统的SIGTERM清理可以执行。
 releaseHeldRA();
 setRadio(NO);
 os_unfair_lock_lock(&stateLock);NSArray *aliases=ipv6Aliases?[ipv6Aliases copy]:@[];os_unfair_lock_unlock(&stateLock);
 BOOL aliasesRemoved=YES;
 for(NSDictionary *entry in aliases)if(if_nametoindex([entry[@"interface"] UTF8String])==[entry[@"index"] unsignedIntValue]&&IH16HasIPv6Address(entry[@"interface"],entry[@"address"])){
  if(!IHNativeIfconfigUntil(@[entry[@"interface"],@"inet6",entry[@"address"],@"-alias"],deadline,NULL))aliasesRemoved=NO;
 }
 if(store&&setQueue)setQueue(store,NULL);
 if(readinessToken>=0){notify_cancel(readinessToken);readinessToken=-1;}
 if(routeSource)dispatch_source_cancel(routeSource);if(ownerTimer)dispatch_source_cancel(ownerTimer);
 dispatch_sync(watchQueue,^{});if(routeFD>=0){close(routeFD);routeFD=-1;}
 os_unfair_lock_lock(&controlLock);
 if(controlStore){if(removeValue)removeValue(controlStore,(__bridge CFStringRef)IH16ControlKey);CFRelease(controlStore);controlStore=NULL;}
 os_unfair_lock_unlock(&controlLock);
 // USB网桥对象可能保留；以系统服务已关闭且无共享接口为清理完成条件。
 double settleDeadline=MIN(deadline,IHMonotonicTime()+3);
 while(IHMonotonicTime()<settleDeadline&&!IH16SharingStopped())usleep(100000);
 if(aliasesRemoved&&IH16SharingStopped()){IHNativeSetForwarding(AF_INET,baseline4);IHNativeSetForwarding(AF_INET6,baseline6);unlink(IHNativeJournalPath.fileSystemRepresentation);}
 else{setFailure(@"系统热点网桥未释放，已阻断转发并保留恢复日志。");blockForwarding();}
 publish(currentFailure().length?@"failed":@"stopped",NO);
}
static void runSession(void){@autoreleasepool{
 baseline4=IHKernelForwarding(AF_INET);baseline6=IHKernelForwarding(AF_INET6);
 if(baseline4<0||baseline6<0||!journal()){setFailure(@"无法保存内核转发基线。");publish(@"failed",NO);CFRunLoopStop(CFRunLoopGetMain());return;}
 do{
  NSDictionary *initial=currentSession();
  BOOL ipv6=IHNativeIPv6Enabled(initial);
  if(ipv6){struct in6_addr address={0};arc4random_buf(address.s6_addr,8);address.s6_addr[0]=0xfd;char text[INET6_ADDRSTRLEN];inet_ntop(AF_INET6,&address,text,sizeof(text));NSString *pfx=[@(text) stringByAppendingString:@"/64"];
   NSString *wifi=pfx;address.s6_addr[7]^=1;inet_ntop(AF_INET6,&address,text,sizeof(text));NSString *usb=[@(text) stringByAppendingString:@"/64"];
   NSMutableDictionary *updated=[initial mutableCopy];updated[@"prefix"]=pfx;updated[@"prefixes"]=@{@"wifi":wifi,@"usb":usb};
   os_unfair_lock_lock(&stateLock);prefix=pfx;session=[updated copy];os_unfair_lock_unlock(&stateLock);
   if(!IHNativeWriteJSON(IHNativeSessionPath,updated)){setFailure(@"无法保存本轮IPv6前缀授权。");break;}}
  os_unfair_lock_lock(&stateLock);startedAt=NSDate.date;os_unfair_lock_unlock(&stateLock);
  if(!watchVPN()||(ipv6&&!serveControl())){setFailure(@"具名VPN事件门控或本地只读控制服务不可用。");break;}
  NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:15];double readySince=0;
  blockForwarding();if(!publish(@"waitingVPN",NO)){setFailure(@"无法保存VPN等待状态。");break;}
  BOOL settled=NO;
  while(deadline.timeIntervalSinceNow>0&&!atomic_load(&ending)){
   if(IHVPNStartupSettled(&readySince,IHMonotonicTime(),validVPN())){settled=YES;break;}
   dispatch_semaphore_wait(readinessWake,dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC));
  }
  if(!settled){if(!atomic_load(&userStopRequested))setFailureIfEmpty(@"VPN服务配置未在启动期限内稳定，未开启热点。");break;}
  atomic_store(&controlActive,ipv6);if(!publish(@"startingRadio",YES)){setFailure(@"无法保存热点准备状态。");break;}
  // 客户端可能在显式开启前就请求了本轮共享；唯一nonce足以区分旧会话。
  NSTimeInterval requestTime=0;
  double tReq=monotonicTime();os_unfair_lock_lock(&stateLock);radioRequestedAt=tReq;os_unfair_lock_unlock(&stateLock);
  if(!setRadio(YES))break;
  double tRet=monotonicTime();os_unfair_lock_lock(&stateLock);radioReturnedAt=tRet;os_unfair_lock_unlock(&stateLock);
  BOOL configured=NO,upstreamRetried=NO;
  readySince=0;
  while(deadline.timeIntervalSinceNow>0&&!atomic_load(&ending)){
   NSDictionary *current=currentSession();
   NSDictionary *diagnostic=IHNativeReadJSON(IH16MisdState);
   if([diagnostic[@"nonce"] isEqual:current[@"nonce"]]&&[diagnostic[ipv6?@"nat66Committed":@"nat44Committed"] boolValue]&&(!ipv6||[diagnostic[@"raConfigurationReady"] boolValue])){
    NSArray<NSString*> *foundBridges=IH16SessionBridges(current);
    os_unfair_lock_lock(&stateLock);bridgeNames=foundBridges;bridgeName=foundBridges.firstObject;os_unfair_lock_unlock(&stateLock);
    if(foundBridges.count&&validVPN()){configured=YES;break;}
   }
   if(IHVPNUpstreamRetryAllowed(diagnostic,current[@"nonce"],upstreamRetried)&&validVPN()){
    upstreamRetried=YES;
    os_unfair_lock_lock(&stateLock);startupRetries++;os_unfair_lock_unlock(&stateLock);
    requestTime=NSDate.date.timeIntervalSince1970;
    if(!setRadio(YES))break;
   }
   BOOL ready=IHVPNStartupSettled(&readySince,IHMonotonicTime(),validVPN());
   os_unfair_lock_lock(&stateLock);NSUInteger retriesNow=startupRetries;os_unfair_lock_unlock(&stateLock);
   if(ready&&IHVPNStartupRetryAllowed(IHNativeReadJSON(IHSourceHookPath),current[@"nonce"],requestTime,retriesNow)){
    os_unfair_lock_lock(&stateLock);startupRetries++;os_unfair_lock_unlock(&stateLock);
    if(!setRadio(NO))break;readySince=0;settled=NO;
    while(deadline.timeIntervalSinceNow>0&&!atomic_load(&ending)){
     if(IHVPNStartupSettled(&readySince,IHMonotonicTime(),validVPN())){settled=YES;break;}
     dispatch_semaphore_wait(readinessWake,dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC));
    }
    if(!settled)break;requestTime=NSDate.date.timeIntervalSince1970;
    if(!publish(@"startingRadio",YES)||!setRadio(YES))break;
   }
   dispatch_semaphore_wait(readinessWake,dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC));
  }
  if(!configured||currentFailure().length||!journal()){if(!atomic_load(&userStopRequested))setFailureIfEmpty(ipv6?@"系统未确认匹配本轮VPN的NAT66和热点网桥，未放行。":@"系统未确认匹配本轮VPN的NAT44和热点网桥，未放行。");break;}
  if(ipv6&&!ensureIPv6Gateways()){if(!atomic_load(&userStopRequested))setFailureIfEmpty(@"无法安装本轮IPv6网关，未放行。");break;}
  // 网关别名安装会再次触发路由变化；在原启动期限内等门控通过，不能只试一次。
  __block BOOL opened=NO;
  while(!opened&&!atomic_load(&ending)&&deadline.timeIntervalSinceNow>0){
   dispatch_sync(watchQueue,^{
    if(validVPN()&&!IHNativeSetForwarding(AF_INET,1)&&!IHNativeSetForwarding(AF_INET6,ipv6?1:0)&&IHKernelForwarding(AF_INET)==1&&IHKernelForwarding(AF_INET6)==(ipv6?1:0)){
     atomic_store(&gateOpen,true);
     double nowMono=monotonicTime();
     os_unfair_lock_lock(&stateLock);started=YES;readyAt=nowMono;os_unfair_lock_unlock(&stateLock);
     opened=publish(@"running",YES);
    }
    if(!opened)blockForwarding();
   });
   if(!opened)dispatch_semaphore_wait(readinessWake,dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC));
  }
  if(!opened){if(!atomic_load(&userStopRequested))setFailureIfEmpty(@"VPN门控没有在启动期限内通过校验。");break;}
  if(ipv6)releaseHeldRA();
  dispatch_semaphore_wait(ended,DISPATCH_TIME_FOREVER);
 }while(NO);
 atomic_store(&ending,true);cleanup();CFRunLoopStop(CFRunLoopGetMain());
}}
int main(int argc,char **argv){@autoreleasepool{
 startupAt=monotonicTime();
 if(geteuid()||argc!=2)return 2;
 // close-on-exec启动可能关闭标准输出；先补齐，避免后续子进程管道重用1/2后被关闭。
 for(int fd=0;fd<3;fd++){if(fcntl(fd,F_GETFD)<0){int opened=open("/dev/null",fd==0?O_RDONLY:O_WRONLY);if(opened<0)return 5;if(opened!=fd){if(dup2(opened,fd)<0){close(opened);return 5;}close(opened);}}fcntl(fd,F_SETFD,0);}
 session=IHNativeReadJSON(IHNativeSessionPath);if(![session[@"backend"] isEqual:IH16Backend]||![session[@"nonce"] isEqual:@(argv[1])]||!IHNativeProcess([session[@"parentPID"] intValue],"ioshotspotd")||!ownerValid())return 3;ipv6Aliases=[NSMutableArray new];
 radio=[[IHNetwork alloc]initForHotspotControl];ended=dispatch_semaphore_create(0);readinessWake=dispatch_semaphore_create(0);watchQueue=dispatch_queue_create("com.newbie.ioshotspot.named16.watch",DISPATCH_QUEUE_SERIAL);
 signal(SIGPIPE,SIG_IGN);signal(SIGTERM,SIG_IGN);signal(SIGINT,SIG_IGN);
 termSource=dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL,SIGTERM,0,watchQueue);dispatch_source_set_event_handler(termSource,^{atomic_store(&userStopRequested,true);requestStop(nil);});dispatch_resume(termSource);
 intSource=dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL,SIGINT,0,watchQueue);dispatch_source_set_event_handler(intSource,^{atomic_store(&userStopRequested,true);requestStop(nil);});dispatch_resume(intSource);
 dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{runSession();});CFRunLoopRun();return currentFailure().length?1:0;
}}
