#import <Foundation/Foundation.h>
#import "IHNetwork.h"
#import "IHStore.h"
#import "IHClients.h"
#import "IHVPNConnector.h"
#import "IHVPNMemory.h"
#import "../common/IHSharingRuntime.h"
#import "../common/IHProtocol.h"
#import "../common/IHUnixSocket.h"
#import "../common/IHKernelVPN.h"
#import "../common/IHKernelRoute.h"
#import "../common/IHSourceMode.h"
#import "../common/IHVPNStartup.h"
#import "../common/IHLiveSharing.h"
#import "../common/IHWiFiResume.h"
#import "../common/IHIPv6Handoff.h"
#import "../common/IHHookReadiness.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <notify.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <errno.h>

#ifndef IH_BUILD_VERSION
#define IH_BUILD_VERSION "development"
#endif

#define dataDirectory IHDataDirectory
#define journalPath IHNetworkJournalPath
static NSString * const unsupportedSourceMessage=@"不支持该共享来源。";
static BOOL IHSupportedSource(NSString *source){return IHSourceModeSupported(source);}
static BOOL IHSameVPNTunnel(NSDictionary *first,NSDictionary *second){
 if(!first.count||!second.count)return NO;
 for(NSString *key in @[@"interface",@"interfaceIndex",@"serviceID"])if(![first[key] isEqual:second[key]])return NO;
 return YES;
}
@interface IHService:NSObject
@property(nonatomic,strong) IHNetwork *network;
@property(nonatomic,strong) IHStore *store;
@property(nonatomic,strong) IHClients *clients;
@property(nonatomic,strong) dispatch_source_t expiryTimer;
@property(nonatomic,strong) NSDate *expiryDeadline;
@property(nonatomic,strong) NSDate *expiryRetryAfter;
@property(nonatomic,copy) NSString *expiryError;
@property(nonatomic) NSUInteger expiryGeneration;
@property(nonatomic,strong) NSMutableDictionary *seenClientPackets;
@property(nonatomic,strong) NSDictionary *baseline;
@property(nonatomic,strong) NSDictionary *previousCounters;
@property(nonatomic,strong) NSDate *sessionStart,*idleSince,*lastCheckpoint;
@property(nonatomic) uint64_t sessionRx,sessionTx;
@property(nonatomic,strong) dispatch_source_t timer,listener;
@property(nonatomic,copy) NSString *lastError,*measuredInterface;
@property(nonatomic) BOOL processing;
@property(nonatomic,strong) IHVPNConnector *vpnConnector;
@property(nonatomic,copy) NSString *selectedSource;
@property(nonatomic,strong) NSDictionary *selectedIdentity;
@property(nonatomic) BOOL sharingRequested,sharingFailed,waitingForUpstream;
@property(nonatomic) BOOL liveGateOpen,liveStartPending,liveStartRetried,liveWasOn;
@property(nonatomic) unsigned liveInterfaceIndex;
@property(nonatomic) double liveStartAt,liveChangedAt,liveReadySince;
@property(nonatomic,copy) NSString *liveNonce,*liveUpstream,*liveIPv6Prefix;
@property(nonatomic,copy) NSString *liveNAT66Address;
@property(nonatomic,strong) NSMutableDictionary *nat66SourceCache;
@property(nonatomic) BOOL liveIPv6Ready;
@property(nonatomic,strong) NSDictionary *liveBinding;
@property(nonatomic,strong) NSArray *liveBridges;
@property(nonatomic,strong) dispatch_source_t liveTimer;
- (NSDictionary*)request:(NSDictionary*)request;
- (void)event;
- (BOOL)captureNetworkBaseline:(NSError**)error;
- (BOOL)syncNativeSourcePolicy:(NSError**)error;
- (NSDictionary*)currentKernelVPNBinding;
- (NSDictionary*)networkSnapshot;
- (NSString*)effectiveSource;
- (NSDictionary*)startSharing;
- (NSDictionary*)beginAutomaticVPNStart;
- (NSDictionary*)sharingCapabilities;
- (NSDictionary*)startupHookReadiness;
- (NSDictionary*)startupHookFailure:(NSString*)command;
- (void)reconcileSharing;
- (BOOL)usesLiveSharing;
- (void)reconcileLiveSharing;
- (void)resetLiveSharing;
- (void)closeLiveGate;
@end
@implementation IHService
- (NSDictionary*)currentKernelVPNBinding{return IHKernelVPNBinding();}
- (NSDictionary*)networkSnapshot {
 NSMutableDictionary *value=[_network.snapshot mutableCopy];
 if([self usesLiveSharing]&&_liveGateOpen&&_liveUpstream.length){value[@"upstream"]=_liveUpstream;value[@"externalInterfaces"]=@[_liveUpstream];}
 return value;
}
- (instancetype)init {if((self=[super init])){
 _vpnConnector=[IHVPNConnector new];_store=[[IHStore alloc]initWithDirectory:dataDirectory];_network=[IHNetwork new];_lastError=@"";
 _clients=[[IHClients alloc]initWithQueue:dispatch_get_main_queue()];_seenClientPackets=[NSMutableDictionary dictionary];
 NSData *saved=[NSData dataWithContentsOfFile:journalPath];if(saved){id v=[NSJSONSerialization JSONObjectWithData:saved options:0 error:nil];if([v isKindOfClass:NSDictionary.class])_baseline=v;else _lastError=@"恢复日志损坏，禁止启动新的网络修改。";}
 __weak IHService *weak=self;_network.changed=^{[weak event];};_clients.changed=^{[weak collectClients];[weak announce];};
 static int resumeCacheToken=-1;
 if(resumeCacheToken<0)notify_register_dispatch(IHWiFiResumeCacheNotification,&resumeCacheToken,dispatch_get_main_queue(),^(int token){[weak announce];});
 [self writeSharingRuntimeEnabled:NO error:nil];
 // 服务重启后先恢复项目拥有的网络变化，再允许新会话，避免残留转发。
 if(_baseline){NSError *error=nil;if([_network restoreBaseline:_baseline error:&error]){[[NSFileManager defaultManager]removeItemAtPath:journalPath error:nil];_baseline=nil;}else _lastError=error.localizedDescription?:@"网络恢复未完成。";}
 // VPN会话在服务重启后要求重新启用，不自动复用上一次隧道授权。
 if([@[@"vpn",@"auto"] containsObject:_store.config[@"source"]]||!IHSupportedSource(_store.config[@"source"]))[_store updateConfig:@{@"enabled":@NO} error:nil];
 // 启用状态恢复后同步非VPN来源，系统设置开关也必须读取到当前选择。
 NSError *policyError=nil;if(![self syncNativeSourcePolicy:&policyError])_lastError=policyError.localizedDescription?:@"共享来源同步失败。";
 [_store expireAt:NSDate.date];[_store save];[self event];
 }return self;}
- (void)dealloc {[self resetLiveSharing];[_vpnConnector cancel];}
- (void)scheduleExpiry {
 // 其他状态事件也可能已成功保存；清掉本清理任务的旧失败状态，避免阻止后续启动。
 if(_expiryRetryAfter&&!_store.lastError){if([_lastError isEqual:_expiryError])_lastError=@"";_expiryError=nil;_expiryRetryAfter=nil;}
 NSDate *now=NSDate.date,*deadline=[_store nextExpiryDateAfter:now];
 // 失败后使用固定的绝对重试时刻，状态事件不能反复把重试向后推迟。
 if(deadline&&_expiryRetryAfter&&[deadline compare:_expiryRetryAfter]==NSOrderedAscending)deadline=_expiryRetryAfter;
 if(_expiryTimer&&[_expiryDeadline isEqual:deadline])return;
 // 已到期的数据只排一个即时任务，避免重复状态事件取消后重新排队。
 if(_expiryTimer&&deadline&&[deadline compare:now]!=NSOrderedDescending&&[_expiryDeadline compare:now]!=NSOrderedDescending)return;
 if(_expiryTimer){dispatch_source_cancel(_expiryTimer);_expiryTimer=nil;}NSUInteger generation=++_expiryGeneration;_expiryDeadline=deadline;if(!deadline)return;
 _expiryTimer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());
 NSTimeInterval absolute=deadline.timeIntervalSince1970;struct timespec wall={.tv_sec=(time_t)absolute,.tv_nsec=(long)((absolute-(time_t)absolute)*NSEC_PER_SEC)};
 dispatch_source_set_timer(_expiryTimer,dispatch_walltime(&wall,0),DISPATCH_TIME_FOREVER,0);
 __weak IHService *weak=self;dispatch_source_set_event_handler(_expiryTimer,^{IHService *strong=weak;if(!strong||strong.expiryGeneration!=generation)return;
 if(strong.expiryTimer){dispatch_source_cancel(strong.expiryTimer);strong.expiryTimer=nil;}strong.expiryDeadline=nil;
 [strong.store expireAt:NSDate.date];if(![strong.store save]){strong.expiryError=strong.store.lastError.localizedDescription?:@"保留期限清理无法保存。";strong.lastError=strong.expiryError;strong.expiryRetryAfter=[NSDate dateWithTimeIntervalSinceNow:60];}
 else{if([strong.lastError isEqual:strong.expiryError])strong.lastError=@"";strong.expiryError=nil;strong.expiryRetryAfter=nil;}
 [strong scheduleExpiry];});dispatch_resume(_expiryTimer);
}
- (void)collectClients {
 NSDate *now=NSDate.date;NSArray *observed=[_clients clientsAt:now];NSMutableSet *identities=[NSMutableSet set];
 for(NSDictionary *client in observed){NSString *identity=client[@"id"];NSNumber *last=client[@"lastPacket"];if(!identity||!last)continue;[identities addObject:identity];if([_seenClientPackets[identity] isEqual:last])continue;
 [_store observeClients:@[client] at:[NSDate dateWithTimeIntervalSince1970:last.doubleValue]];_seenClientPackets[identity]=last;}
 // IHClients淘汰30天旧记录时同步删除去重缓存中的身份，不额外保留历史标识。
 for(NSString *identity in _seenClientPackets.allKeys)if(![identities containsObject:identity])[_seenClientPackets removeObjectForKey:identity];
}
- (BOOL)writeSharingRuntimeEnabled:(BOOL)enabled error:(NSError**)error {
 NSString *source=[self effectiveSource];NSMutableDictionary *value=[@{@"version":@1,@"enabled":@(enabled),@"source":source,@"sourceMode":_store.config[@"source"]?:@"cellular",@"upstream":[source isEqual:@"wifi"]?@"en0":@"",@"vpnIPv6":_store.config[@"vpnIPv6"]?:@NO} mutableCopy];
 if([self usesLiveSharing]){
  value[@"liveSwitch"]=@1;value[@"liveNonce"]=_liveNonce?:@"";value[@"upstream"]=_liveUpstream?:@"";
  value[@"daemonPID"]=@(getpid());value[@"liveInterfaceIndex"]=@(_liveInterfaceIndex);value[@"liveGateOpen"]=@(_liveGateOpen);
  value[@"vpnBinding"]=_liveBinding?:@{};
  value[@"liveIPv6Prefix"]=_liveIPv6Prefix?:@"";value[@"liveIPv6Ready"]=@(_liveIPv6Ready);
  value[@"liveNAT66Address"]=_liveNAT66Address?:@"";
  value[@"liveRadioRequested"]=@(_sharingRequested);
  value[@"liveWiFiIPv6"]=@([source isEqual:@"wifi"]&&IHKernelRouteIndex(AF_INET6,"2606:4700:4700::1111")==if_nametoindex("en0"));
 }

 // 先以0600创建临时文件，再替换授权；替换后chmod会暴露短暂的0644窗口。
 if(IHNativeWriteJSON(IHSourceRuntimePath,value))return YES;
 if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:errno?:EIO userInfo:@{NSLocalizedDescriptionKey:@"无法原子保存共享授权。"}];return NO;
}
- (BOOL)captureNetworkBaseline:(NSError**)error {
 if(_baseline)return YES;
 NSDictionary *baseline=[_network captureBaseline];NSData *data=[NSJSONSerialization dataWithJSONObject:baseline options:0 error:error];
 if(!data||![data writeToFile:journalPath options:NSDataWritingAtomic error:error])return NO;
 _baseline=baseline;
 if(chmod(journalPath.fileSystemRepresentation,0600)){if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];return NO;}return YES;
}
- (BOOL)syncNativeSourcePolicy:(NSError**)error {
 NSString *source=[self effectiveSource];
 if(!IHSupportedSource(source))return [self writeSharingRuntimeEnabled:NO error:error];
 BOOL enabled=[_store.config[@"enabled"] boolValue];
 // 系统设置能直接启动热点，因此必须在发布来源策略前持久化原始状态。
 if(enabled&&![self captureNetworkBaseline:error])return NO;
 return [self writeSharingRuntimeEnabled:enabled error:error];
}
- (NSString*)effectiveSource {
 NSString *mode=_store.config[@"source"]?:@"cellular";
 return [mode isEqual:@"auto"]?(_sharingRequested&&_selectedSource?_selectedSource:IHResolvedSource(mode,[_network.snapshot[@"vpnConnected"] boolValue],[_network.snapshot[@"wifiConnected"] boolValue])):mode;
}
- (BOOL)currentVPNRoutesReady:(NSDictionary*)binding {
 return IHKernelRoutesMatch([binding[@"interfaceIndex"] unsignedIntValue],NO);
}
- (NSDictionary*)sharingDetection {
 NSDictionary *current=[self currentKernelVPNBinding],*binding=current;
 NSDictionary *previous=_selectedIdentity[@"binding"];
 // 主网络发布可能暂时落后于VPN连接；同一服务的旧绑定只用于保留选择。
 // 新会话仍必须取得当前有效绑定及路由，不能用旧绑定通过启动预检。
 if([_network.snapshot[@"connectedVPNServiceIDs"] containsObject:previous[@"serviceID"]?:@""]&&
    (!binding.count||([binding[@"serviceID"] isEqual:previous[@"serviceID"]]&&IHVPNIdentityMatches(previous))||
     (IHSameVPNTunnel(previous,current)&&![self currentVPNRoutesReady:current])))binding=previous;
 BOOL currentBinding=IHNativeBindingMatches(binding,current,NO);
 BOOL vpn=binding.count>0||[_network.snapshot[@"vpnConnected"] boolValue];
 NSString *source=IHResolvedSource(_store.config[@"source"],vpn,[_network.snapshot[@"wifiConnected"] boolValue]);
 BOOL upstreamReady=[_network.snapshot[@"wifiConnected"] boolValue]||[_network.snapshot[@"cellularConnected"] boolValue];
 return @{@"source":source,@"binding":binding?:@{},@"vpnReady":@(currentBinding&&binding.count>0&&[self currentVPNRoutesReady:binding]),@"upstreamReady":@(upstreamReady)};
}
- (void)blockSharingForwarding {
 IHNativeSetForwarding(AF_INET,0);IHNativeSetForwarding(AF_INET6,0);
}
#include "IHLiveSharing.inc"
- (NSDictionary*)sharingCapabilities {
 NSDictionary *hooks=IHNativeReadJSON(IHSharingHookStatePath),*wifi=IHNativeReadJSON(IHSourceHookPath),*usb=IHNativeReadJSON(IHUSBSourceHookPath);
 BOOL wifiReady=[wifi[@"build"] isEqual:@(IHSourcePolicyBuild)]&&[wifi[@"hookInstalled"] boolValue]&&IHNativeProcess([wifi[@"pid"] intValue],"wifid");
 BOOL usbReady=[usb[@"build"] isEqual:@(IHSourcePolicyBuild)]&&[usb[@"hookInstalled"] boolValue]&&IHNativeProcess([usb[@"pid"] intValue],"UserEventAgent");
 BOOL current=[hooks[@"sourcePolicyBuild"] isEqual:@(IHSourcePolicyBuild)]&&IHNativeProcess([hooks[@"pid"] intValue],"misd");
 return @{@"wifiSourceHookReady":@(wifiReady),@"usbSourceHookReady":@(usbReady),@"wifiNativePrefixReady":@(current&&[hooks[@"wifiPrefixReady"] boolValue]),@"liveSwitchReady":@(wifiReady&&usbReady&&current&&[hooks[@"liveSwitchReady"] boolValue])};
}
- (void)reconcileSharing {if([self usesLiveSharing])[self reconcileLiveSharing];}
- (NSDictionary*)startSharing {
 NSError *error=nil;
 if(!IHSupportedSource(_store.config[@"source"]))return [self failure:unsupportedSourceMessage];
 if(![_store.config[@"enabled"] boolValue])return [self failure:@"请先启用 iOSHotspot。"];
 if(_store.readOnly)return [self failure:_store.lastError.localizedDescription?:@"存储处于只读保护状态。"];
 if([[self effectiveSource] isEqual:@"wifi"]){
  NSDictionary *capabilities=[self sharingCapabilities];
  if(![capabilities[@"wifiSourceHookReady"] boolValue]||![capabilities[@"wifiNativePrefixReady"] boolValue])return [self failure:@"Wi-Fi来源所需具名模块尚未就绪。"];
 }
 if(![self writeSharingRuntimeEnabled:YES error:&error]||![self captureNetworkBaseline:&error])return [self failure:error.localizedDescription];
 _lastError=@"";
 if(![_network setHotspot:YES error:&error])return [self failure:error.localizedDescription];
 [self record:@"startRequested" details:@{@"source":[self effectiveSource]}];[self event];return [self status];
}

- (void)announce {
 static int token=-1;
 if(token<0)notify_register_check(IHWiFiResumeAvailableNotification,&token);
 NSDictionary *hook=IHNativeReadJSON(IHWiFiResumeStatePath);
 BOOL ready=[hook[@"packageVersion"] isEqual:@(IH_BUILD_VERSION)]&&[hook[@"installed"] isEqual:@YES]&&
   [hook[@"cacheReady"] isEqual:@YES]&&IHNativeProcess([hook[@"pid"] intValue],"wifid");
 BOOL allowed=ready&&[_store.config[@"enabled"] isEqual:@YES]&&IHWiFiResumeSourceAllowed(_store.config[@"source"])&&
   _sharingRequested&&[_network.snapshot[@"hotspotOn"] boolValue];
 if(token>=0)notify_set_state(token,allowed?(uint64_t)(IHMonotonicTime()+20):0);
 notify_post("com.newbie.ioshotspot.changed");
}
- (void)record:(NSString*)type details:(NSDictionary*)details {[_store appendEvent:type details:details at:NSDate.date];[_store save];[self scheduleExpiry];[self announce];}
- (NSString*)metricInterface {
 NSDictionary *counters=[_network interfaceCounters];
 // 仅在真实内侧热点接口计量。
 for(id item in [self networkSnapshot][@"internalInterfaces"]){NSString *name=nil;if([item isKindOfClass:NSString.class])name=item;else if([item isKindOfClass:NSDictionary.class])name=item[@"InterfaceName"]?:item[@"interfaceName"]?:item[@"Name"];if(name&&counters[name])return name;}
 return @"";
}
- (void)sample {
 NSString *name=[self metricInterface];NSDictionary *counters=[_network interfaceCounters];NSDictionary *current=counters[name];NSDate *now=NSDate.date;
 if(current&&[_measuredInterface isEqual:name]&&_previousCounters){uint64_t oldIn=[_previousCounters[@"rx"] unsignedLongLongValue],oldOut=[_previousCounters[@"tx"] unsignedLongLongValue];uint64_t in=[current[@"rx"] unsignedLongLongValue],out=[current[@"tx"] unsignedLongLongValue];
  // 若系统重建接口导致计数归零，重新建立基线，绝不产生巨大虚假差值。
  uint64_t upload=in>=oldIn?in-oldIn:0,download=out>=oldOut?out-oldOut:0;
  _sessionRx+=download;_sessionTx+=upload;[_store recordRx:download tx:upload at:now];
 }
 _previousCounters=current;_measuredInterface=name;
 if(!_lastCheckpoint||[now timeIntervalSinceDate:_lastCheckpoint]>=60){[_store save];_lastCheckpoint=now;}
}
- (void)event {
 if(_processing)return;_processing=YES;[_network refresh];[self reconcileSharing];
 if(_waitingForUpstream){_processing=NO;[self announce];return;}
 BOOL active=[[self networkSnapshot][@"hotspotOn"] boolValue];BOOL enabled=[_store.config[@"enabled"] boolValue];
 NSDictionary *snapshot=[self networkSnapshot];NSArray *internal=snapshot[@"internalInterfaces"]?:@[];[_clients updateInterfaces:enabled?internal:@[] systemSnapshot:snapshot];[self collectClients];
 if(active&&enabled){
  if(!_sessionStart){_sessionStart=NSDate.date;_sessionRx=0;_sessionTx=0;_idleSince=NSDate.date;_previousCounters=nil;}
  [self sample];
  if(!_timer){_timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());dispatch_source_set_timer(_timer,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC),5*NSEC_PER_SEC,NSEC_PER_SEC);__weak IHService *weak=self;dispatch_source_set_event_handler(_timer,^{[weak event];});dispatch_resume(_timer);}
  NSUInteger clients=[_network.snapshot[@"clientCount"] unsignedIntegerValue];if(clients)_idleSince=nil;else if(!_idleSince)_idleSince=NSDate.date;
  NSString *reason=nil;NSInteger idle=[_store.config[@"idleMinutes"] integerValue],batteryLimit=[_store.config[@"lowBatteryPercent"] integerValue];uint64_t dailyLimit=[_store.config[@"dailyLimitBytes"] unsignedLongLongValue];
  NSDictionary *totals=[_store totalsAt:NSDate.date];NSInteger battery=[_network batteryPercent];
  if(idle&&_idleSince&&[NSDate.date timeIntervalSinceDate:_idleSince]>=idle*60)reason=@"idle";
  if(batteryLimit&&battery>=0&&battery<=batteryLimit)reason=@"lowBattery";
  if(dailyLimit&&[totals[@"todayRx"] unsignedLongLongValue]+[totals[@"todayTx"] unsignedLongLongValue]>=dailyLimit)reason=@"dailyLimit";
  if(![self usesLiveSharing]&&[[self effectiveSource] isEqual:@"wifi"]&&[_network.snapshot[@"externalInterfaces"] count]&&![_network.snapshot[@"upstream"] isEqual:@"en0"])reason=@"selectedSourceUnavailable";
  if(reason){NSDictionary *response=[self request:@{@"command":@"stop"}];if(![response[@"ok"] boolValue])_lastError=response[@"error"]?:@"自动停止失败。";[self record:@"automaticStop" details:@{@"reason":reason}];}
 }else{
  if(_timer){dispatch_source_cancel(_timer);_timer=nil;}
  if(_sessionStart){[_store save];_sessionStart=nil;_previousCounters=nil;_measuredInterface=@"";[self record:@"sessionEnded" details:@{}];}
 }
 [_store expireAt:NSDate.date];[self scheduleExpiry];_processing=NO;[self announce];
}
- (NSDictionary*)status {
 [_network refresh];NSMutableDictionary *result=[[self networkSnapshot] mutableCopy];[result removeObjectForKey:@"sharing"];
 result[@"ok"]=@YES;result[@"enabled"]=_store.config[@"enabled"];result[@"config"]=_store.config;result[@"source"]=_store.config[@"source"];result[@"effectiveSource"]=[self effectiveSource];
 [self collectClients];NSMutableArray *recent=[NSMutableArray array];NSArray *history=[_store historyAt:NSDate.date];NSDictionary *names=[NSDictionary dictionaryWithObjects:[history valueForKey:@"name"] forKeys:[history valueForKey:@"id"]];
 for(NSDictionary *client in [_clients clientsAt:NSDate.date])if([client[@"activeRecent"] boolValue]){NSMutableDictionary *value=[client mutableCopy];if(names[value[@"id"]])value[@"name"]=names[value[@"id"]];value[@"connected"]=@YES;[recent addObject:value];}
 result[@"clients"]=recent;result[@"clientDiscovery"]=_clients.diagnostics;result[@"history"]=history;
 result[@"sessionStarted"]=_sessionStart?@(_sessionStart.timeIntervalSince1970):@0;result[@"sessionRx"]=@(_sessionRx);result[@"sessionTx"]=@(_sessionTx);
 [result addEntriesFromDictionary:[_store totalsAt:NSDate.date]];
 result[@"lastError"]=_store.lastError.localizedDescription?:(_network.error.length?_network.error:_lastError);
 NSDictionary *capabilities=[self sharingCapabilities];BOOL live=[self usesLiveSharing],vpnSelected=[[self effectiveSource] isEqual:@"vpn"];
 result[@"vpnSharing"]=@{@"supported":capabilities[@"liveSwitchReady"],@"capabilities":capabilities,@"phase":live&&_liveGateOpen&&vpnSelected?@"running":(live&&vpnSelected&&_sharingRequested?@"paused":@"idle"),@"gateOpen":@(_liveGateOpen),@"nonce":_liveNonce?:@"",@"binding":_liveBinding?:@{},@"vpnIPv6":_store.config[@"vpnIPv6"]?:@NO,@"ipv6Forwarding":@(_liveGateOpen&&_liveIPv6Ready),@"nat66Address":_liveNAT66Address?:@"",@"backend":@(IHSourcePolicyBuild),@"privateOffsets":@NO,@"userspacePacketRelay":@NO,@"error":_lastError?:@""};
 result[@"automaticSource"]=@{@"active":@([_store.config[@"source"] isEqual:@"auto"]),@"requested":@(_sharingRequested),@"wirelessPreserved":@(live),@"phase":_sharingFailed?@"failed":_waitingForUpstream?@"waitingUpstream":(_sharingRequested&&!_liveGateOpen)?(vpnSelected?@"waitingVPN":@"switching"):@"idle"};
 result[@"version"]=@IH_BUILD_VERSION;result[@"osVersion"]=[NSProcessInfo processInfo].operatingSystemVersionString;
 result[@"vpnAutoConnect"]=_vpnConnector.state?:@{@"supported":@NO,@"busy":@NO,@"phase":@"idle",@"error":@""};
 result[@"vpnMemory"]=IHVPNMemorySnapshot();
 result[@"batteryPercent"]=@([_network batteryPercent]);result[@"measuredInterface"]=_measuredInterface?:@"";result[@"statisticsScope"]=@"本月仅包含最近30天；上下行仅累计实际热点内侧接口，含网络协议开销。";
 result[@"capabilities"]=@{@"nativeBackend":@(_network.available),@"cellular":@(_network.available),@"auto":@YES,@"wifi":@YES,@"vpn":capabilities[@"liveSwitchReady"],@"clientIdentity":@YES,@"powerPollingWhileOff":@NO};
 return result;
}
- (NSDictionary*)failure:(NSString*)message {return @{@"ok":@NO,@"error":message?:@"未知错误"};}
- (NSDictionary*)startupHookReadiness {return IHStartupHookReadiness(IHVPNMemorySnapshot());}
- (NSDictionary*)startupHookFailure:(NSString*)command {
 NSDictionary *readiness=[self startupHookReadiness];IHLogStartupHookReadiness(readiness,command);
 if([readiness[@"ready"] boolValue])return nil;
 return @{@"ok":@NO,@"error":readiness[@"error"],@"hookReadiness":readiness};
}
- (NSDictionary*)sourceHookState {return IHNativeReadJSON(IHSourceHookPath);}
- (NSDictionary*)beginAutomaticVPNStart {
 if(_vpnConnector.busy)return [self status];
 if(!_vpnConnector.supported)return [self failure:@"系统VPN控制助手不可用，请手动连接VPN。"];
 NSDictionary *capabilities=[self sharingCapabilities];
 if(![capabilities[@"liveSwitchReady"] boolValue])return [self failure:@"VPN共享模块尚未就绪，未自动连接VPN或开启热点。"];
 _lastError=@"";__weak IHService *weak=self;
 BOOL accepted=[_vpnConnector connectWithCompletion:^(NSDictionary *result){
  IHService *strong=weak;if(!strong||!strong.sharingRequested||![strong.store.config[@"enabled"] boolValue]||![strong.store.config[@"autoVPN"] boolValue]||![strong.store.config[@"source"] isEqual:@"vpn"])return;
  if(![result[@"ok"] boolValue]){strong.sharingRequested=NO;strong.sharingFailed=YES;strong.lastError=result[@"error"]?:@"系统VPN连接失败，热点保持关闭。";[strong.vpnConnector recordFailure:strong.lastError];[strong announce];return;}
  NSDictionary *binding=[strong currentKernelVPNBinding];NSString *expected=result[@"selectedServiceID"],*actual=binding[@"serviceID"];
  if(![expected isKindOfClass:NSString.class]||![actual isKindOfClass:NSString.class]||[expected caseInsensitiveCompare:actual]!=NSOrderedSame){strong.sharingRequested=NO;strong.sharingFailed=YES;strong.lastError=@"系统主VPN与自动连接目标不一致，未开启热点。";[strong.vpnConnector recordFailure:strong.lastError];[strong announce];return;}
  // 回到同一开启流程，继续检查DNS、路由及原生共享能力，不跳过原有门控。
  NSDictionary *response=[strong request:@{@"command":@"start"}];if(![response[@"ok"] boolValue]){strong.lastError=response[@"error"]?:@"VPN已连接，但热点启动检查未通过。";[strong.vpnConnector recordFailure:strong.lastError];[strong announce];}
 }];
 if(!accepted)return [self failure:@"无法发起系统VPN连接，热点保持关闭。"];
 [self announce];return [self status];
}
- (NSDictionary*)request:(NSDictionary*)request {
 NSString *command=request[@"command"];NSError *error=nil;
 if([command isEqual:@"status"])return [self status];
 if([command isEqual:@"report"]){NSMutableDictionary *report=[[self status] mutableCopy];[report removeObjectsForKeys:@[@"password",@"ssid",@"clients",@"history"]];report[@"startupHooks"]=[self startupHookReadiness];report[@"events"]=[_store eventsAt:NSDate.date];NSData *data=[NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted error:&error];return data?@{@"ok":@YES,@"report":[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding]}:[self failure:error.localizedDescription];}
 if([command isEqual:@"configure"]){if(![request[@"config"] isKindOfClass:NSDictionary.class])return [self failure:@"配置格式错误。"];
  if(request[@"config"][@"source"]&&!IHSupportedSource(request[@"config"][@"source"]))return [self failure:unsupportedSourceMessage];
  if(request[@"config"][@"enabled"])return [self failure:@"请使用启用或停用命令，以执行完整的网络回滚。"];
  BOOL sourceChanged=request[@"config"][@"source"]&&![_store.config[@"source"] isEqual:request[@"config"][@"source"]];
  for(NSString *key in @[@"autoVPN",@"vpnIPv6"])if(request[@"config"][key]&&![request[@"config"][key] isKindOfClass:NSNumber.class])return [self failure:@"VPN选项格式错误。"];
  BOOL modeChanged=request[@"config"][@"vpnIPv6"]&&[request[@"config"][@"vpnIPv6"] boolValue]!=[_store.config[@"vpnIPv6"] boolValue];
  if((sourceChanged||modeChanged)&&_vpnConnector.busy)return [self failure:@"正在等待VPN连接，请先关闭热点启动请求再更改来源或IPv6选项。"];
  if([request[@"config"][@"autoVPN"] boolValue]&&!_vpnConnector.supported)return [self failure:@"系统VPN控制助手不可用。"];
  // 外部开启VPN或系统热点时SC通知可能尚未处理，不能用上次缓存放行来源切换。
  if(sourceChanged||modeChanged)[_network refresh];
  BOOL sharingStopped=IHSharingIsStopped(_network.snapshot[@"sharing"]);
  if(sourceChanged&&!sharingStopped)return [self failure:@"请先关闭热点，等待共享接口清理完成后再更改来源。"];
  NSDictionary *previous=[_store.config copy];
  if(modeChanged&&[self usesLiveSharing])[self closeLiveGate];
  if(![_store updateConfig:request[@"config"] error:&error])return [self failure:error.localizedDescription];
  if(sourceChanged){[self resetLiveSharing];_waitingForUpstream=NO;_selectedSource=nil;_selectedIdentity=nil;_sharingRequested=NO;_sharingFailed=NO;}
  if(request[@"config"][@"autoVPN"]&&![request[@"config"][@"autoVPN"] boolValue])[_vpnConnector cancel];
  if((request[@"config"][@"source"]||request[@"config"][@"vpnIPv6"])&&![self syncNativeSourcePolicy:&error]){[_store updateConfig:previous error:nil];[self syncNativeSourcePolicy:nil];return [self failure:error.localizedDescription];}
  [self event];return [self status];}
 if([command isEqual:@"rename"]){if(![_store renameClient:request[@"id"] name:request[@"name"] error:&error])return [self failure:error.localizedDescription];return [self status];}
 if([command isEqual:@"clear"]){if(_store.readOnly)return [self failure:_store.lastError.localizedDescription?:@"存储处于只读保护状态，无法清除。"];
  [_clients clearHistory];[_seenClientPackets removeAllObjects];[_store clear];[self scheduleExpiry];_sessionRx=0;_sessionTx=0;_previousCounters=nil;
  if(_store.lastError)return [self failure:_store.lastError.localizedDescription];return [self status];}
 if([command isEqual:@"enable"]){if(!IHSupportedSource(_store.config[@"source"]))return [self failure:unsupportedSourceMessage];
  NSDictionary *hookFailure=[self startupHookFailure:command];if(hookFailure)return hookFailure;
  if([_store.config[@"source"] isEqual:@"vpn"]){
   if(![[self sharingCapabilities][@"liveSwitchReady"] boolValue])return [self failure:@"保持热点的VPN共享模块尚未就绪。"];
   if(![self currentKernelVPNBinding].count&&(![_store.config[@"autoVPN"] boolValue]||!_vpnConnector.supported))return [self failure:@"VPN未就绪且自动连接不可用，未启用共享。"];
  }BOOL wasEnabled=[_store.config[@"enabled"] boolValue];if(![_store updateConfig:@{@"enabled":@YES} error:&error])return [self failure:error.localizedDescription];
  if(![self syncNativeSourcePolicy:&error]){[_store updateConfig:@{@"enabled":@(wasEnabled)} error:nil];[self syncNativeSourcePolicy:nil];return [self failure:error.localizedDescription];}[self event];return [self status];}
 if([command isEqual:@"disable"]){
  NSDictionary *stopped=[self request:@{@"command":@"stop"}];if(![stopped[@"ok"] boolValue])return stopped;
  if(![self writeSharingRuntimeEnabled:NO error:&error])return [self failure:error.localizedDescription];
  if(_baseline){if(![_network restoreBaseline:_baseline error:&error])return [self failure:error.localizedDescription];[[NSFileManager defaultManager]removeItemAtPath:journalPath error:nil];_baseline=nil;}
  if(![_store updateConfig:@{@"enabled":@NO} error:&error])return [self failure:error.localizedDescription];[self event];[self record:@"disabled" details:@{}];return [self status];
 }
 BOOL toggled=[command isEqual:@"toggle"];
 if(toggled){[_network refresh];command=[[self networkSnapshot][@"hotspotOn"] boolValue]?@"stop":@"start";}
 if([command isEqual:@"start"]){
  if(![_store.config[@"enabled"] boolValue])return [self failure:@"请先启用 iOSHotspot。"];
  NSDictionary *hookFailure=[self startupHookFailure:toggled?@"toggle/start":command];if(hookFailure)return hookFailure;
  NSDictionary *reply;
  if([self usesLiveSharing]){
   if(![_store.config[@"enabled"] boolValue])return [self failure:@"请先启用 iOSHotspot。"];
   if(_store.readOnly)return [self failure:_store.lastError.localizedDescription?:@"存储处于只读保护状态。"];
   if(![[self sharingCapabilities][@"liveSwitchReady"] boolValue])return [self failure:@"保持热点的具名共享模块尚未就绪。"];
   _sharingRequested=YES;_sharingFailed=NO;
   if(_vpnConnector.busy)reply=[self status];
   else if([_store.config[@"source"] isEqual:@"vpn"]&&![self currentKernelVPNBinding].count&&[_store.config[@"autoVPN"] boolValue]){
    reply=[self beginAutomaticVPNStart];if(![reply[@"ok"] boolValue]){_sharingRequested=NO;_sharingFailed=YES;}
   }
   else{[self event];reply=_sharingFailed?[self failure:_lastError]:[self status];}
  }else reply=[self startSharing];
  if(toggled&&[reply[@"ok"] boolValue]){NSMutableDictionary *withTarget=[reply mutableCopy];withTarget[@"toggledTo"]=@YES;return withTarget;}
  return reply;
 }
 if([command isEqual:@"stop"]){
  [self sample];if([@[@"wifi",@"vpn"] containsObject:[self effectiveSource]])IHRecordIPv6Prefixes();
  _sharingRequested=NO;_waitingForUpstream=NO;[_vpnConnector cancel];
  if([self usesLiveSharing]){[self closeLiveGate];[self resetLiveSharing];}
  if(![_network setHotspot:NO error:&error]){_sharingFailed=YES;_lastError=error.localizedDescription;return [self failure:_lastError];}
  _sharingFailed=NO;_lastError=@"";[self record:@"stopRequested" details:@{}];[self event];
  NSMutableDictionary *reply=[[self status] mutableCopy];if(toggled)reply[@"toggledTo"]=@NO;return reply;
 }
 return [self failure:@"不支持的命令。"];
}
@end

static IHService *service;
static void handleClient(int fd){@autoreleasepool{
 uid_t uid;gid_t gid;if(getpeereid(fd,&uid,&gid)!=0||(uid!=0&&uid!=501)){close(fd);return;}
 int flags=fcntl(fd,F_GETFL,0);if(flags<0||fcntl(fd,F_SETFL,flags&~O_NONBLOCK)<0){close(fd);return;}
 struct timeval timeout={3,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
 NSMutableData *data=[NSMutableData data];char buf[4096];ssize_t n;
 while((n=read(fd,buf,sizeof(buf)))>0){[data appendBytes:buf length:n];if(data.length>16384)break;if(memchr(buf,'\n',n))break;}
 NSDictionary *response;NSError *error=nil;id request=data.length<=16384?[NSJSONSerialization JSONObjectWithData:data options:0 error:&error]:nil;
 if([request isKindOfClass:NSDictionary.class]){__block NSDictionary *value;dispatch_sync(dispatch_get_main_queue(),^{value=[service request:request];});response=value;}
 else response=@{@"ok":@NO,@"error":@"请求格式无效。"};
 NSData *output=[NSJSONSerialization dataWithJSONObject:response options:0 error:nil];size_t pos=0;while(pos<output.length){ssize_t wrote=write(fd,(char*)output.bytes+pos,output.length-pos);if(wrote<=0)break;pos+=wrote;}close(fd);
}}
int main(int argc,char **argv){@autoreleasepool{
 signal(SIGPIPE,SIG_IGN);
 if(argc>1){NSError *error=nil;NSMutableDictionary *request=[@{@"command":@(argv[1])} mutableCopy];if(argc>2){id args=[NSJSONSerialization JSONObjectWithData:[@(argv[2]) dataUsingEncoding:NSUTF8StringEncoding] options:0 error:&error];if([args isKindOfClass:NSDictionary.class])[request addEntriesFromDictionary:args];else{fprintf(stderr,"invalid JSON\n");return 2;}}
 NSDictionary *response=IHRequest(request,&error);if(!response){fprintf(stderr,"%s\n",error.localizedDescription.UTF8String);return 1;}NSData *data=[NSJSONSerialization dataWithJSONObject:response options:NSJSONWritingPrettyPrinted error:nil];fwrite(data.bytes,1,data.length,stdout);fputc('\n',stdout);return [response[@"ok"] boolValue]?0:2;}
 IHVPNMemoryStart();service=[IHService new];int fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0)return 1;
 fcntl(fd,F_SETFD,FD_CLOEXEC);
 unlink(IHSocketPath.fileSystemRepresentation);
 if(IHUnixSocketOperation(fd,IHSocketPath,YES)<0||listen(fd,8)<0)return 2;chown(IHSocketPath.fileSystemRepresentation,0,501);chmod(IHSocketPath.fileSystemRepresentation,0660);fcntl(fd,F_SETFL,O_NONBLOCK);
 dispatch_source_t listener=dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,fd,0,dispatch_get_main_queue());service.listener=listener;
 dispatch_source_set_event_handler(listener,^{int client;while((client=accept(fd,NULL,NULL))>=0){fcntl(client,F_SETFD,FD_CLOEXEC);dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{handleClient(client);});}});dispatch_resume(listener);
 signal(SIGTERM,SIG_IGN);signal(SIGINT,SIG_IGN);for(int signum=SIGTERM;signum<=SIGTERM;signum++){dispatch_source_t sig=dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL,signum,0,dispatch_get_main_queue());dispatch_source_set_event_handler(sig,^{[service request:@{@"command":@"stop"}];[service.store save];exit(0);});dispatch_resume(sig);}
 CFRunLoopRun();return 0;
}}
