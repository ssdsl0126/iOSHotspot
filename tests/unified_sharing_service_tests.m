#import <Foundation/Foundation.h>
#include <ifaddrs.h>
static int TestGetIfAddrs(struct ifaddrs **head){*head=NULL;return 0;}
static void TestFreeIfAddrs(struct ifaddrs *head){}
#define getifaddrs TestGetIfAddrs
#define freeifaddrs TestFreeIfAddrs
#import "../src/common/IHSharingRuntime.h"
#import "../src/common/IHLiveSharing.h"
#import "../src/common/IHIPv6Handoff.h"
static NSDictionary *runtime;
static BOOL radioOn,ackMissing,ackStale,writeFails,routeReady=YES,dualReady=YES;
static unsigned routeIndex=24;
static double clockValue=100;
static int forwarding4,forwarding6;
static NSString *natSource=@"2001:db8::1234";
static BOOL natSourcePresent=YES,natAckStale;
static NSMutableArray *operations;
static NSArray *Bridges(void){return radioOn?@[@{@"name":@"bridge100",@"index":@36,@"natSource":@"172.20.10.1/28"}]:@[];}
static NSDictionary *ReadJSON(NSString *path){
 if([path isEqual:IHSourceRuntimePath])return runtime;
 if([path isEqual:IHSharingHookStatePath])return @{@"liveSwitchReady":@YES,@"sourcePolicyBuild":@(IHSourcePolicyBuild)};
 if(![path isEqual:IHLiveSharingStatePath]||ackMissing)return nil;
 NSString *prefix=IHLiveIPv6Prefix(runtime,@"172.20.10.1/28");
 return @{@"pid":@1001,@"nonce":ackStale?@"retired":runtime[@"liveNonce"]?:@"",@"upstream":runtime[@"upstream"]?:@"",@"callbackComplete":@YES,@"nat44Committed":@YES,@"nat66Committed":@YES,@"nat66Address":natAckStale?@"2001:db8::dead":runtime[@"liveNAT66Address"]?:@"",@"natSources":@[@"172.20.10.1/28"],@"nat66Prefixes":prefix?@[prefix]:@[]};
}
static BOOL WriteJSON(NSString *path,NSDictionary *value){if(writeFails)return NO;if([path isEqual:IHSourceRuntimePath]){runtime=[value copy];[operations addObject:[value[@"liveGateOpen"] boolValue]?@"gateOpen":@"gateClosed"];}return YES;}
static BOOL Process(pid_t pid,const char *name){return pid==1001;}
static unsigned Index(const char *name){if(!strcmp(name,"utun7"))return 24;if(!strcmp(name,"utun8"))return 25;if(!strcmp(name,"en0"))return 16;if(!strcmp(name,"pdp_ip0"))return 3;return 36;}
static BOOL Routes(unsigned index,BOOL ipv6){return routeReady&&index==routeIndex&&(!ipv6||dualReady);}
static NSDictionary *KernelStore(NSString *key){return @{@"PrimaryInterface":@"pdp_ip0",@"Active":@YES};}
static BOOL Identity(NSDictionary *binding){return binding.count&&dualReady&&[binding[@"interfaceIndex"] unsignedIntValue]==routeIndex;}
static BOOL gatewayPending;
static BOOL HasAddress(NSString *name,NSString *text){return !gatewayPending;}
static NSString *Ifconfig(NSArray *args,NSError **error){return gatewayPending?nil:@"";}
static int SetForwarding(int family,int value){if(family==AF_INET)forwarding4=value;else forwarding6=value;return 0;}
static int GetForwarding(int family){return family==AF_INET?forwarding4:forwarding6;}
static double Clock(void){return clockValue;}
static int Lock(void){return 42;}
static void Unlock(int fd){}
static void RecordPrefixes(void){}
static NSString *NATSource(NSString *name){return natSourcePresent?natSource:nil;}
static BOOL NATAddressAssigned(NSString *name,NSString *address){return natSourcePresent&&address.length&&[address isEqual:natSource];}
// 只替换系统I/O和时钟；请求分派、来源选择与共享状态机均执行生产代码。
#define IHNativeReadJSON ReadJSON
#define IHNativeWriteJSON WriteJSON
#define IHNativeProcess Process
#define if_nametoindex Index
#define IHKernelRoutesMatch Routes
#define IHKernelVPNStore KernelStore
#define IHVPNIdentityMatches Identity
#define IHHasIPv6Address HasAddress
#define IHNativeIfconfig Ifconfig
#define IHNativeSetForwarding SetForwarding
#define IHKernelForwarding GetForwarding
#define IHMonotonicTime Clock
#define IHLiveLockForwarding Lock
#define IHLiveUnlockForwarding Unlock
#define IHLiveBridgeInventory Bridges
#define IHRecordIPv6Prefixes RecordPrefixes
#define IHNAT66SourceAddress NATSource
#define IHNAT66AddressAssigned NATAddressAssigned
// 源地址缓存单独执行真实socket替身测试；共享状态机仍只替换外部选址I/O。
#define IHNAT66CachedSourceAddress(cache,name,generation,now) NATSource(name)
#define main IHProductionMain
#import "../src/daemon/main.m"
#undef main
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wincomplete-implementation"
@implementation IHNetwork @end
#pragma clang diagnostic pop
@interface TestNetwork:IHNetwork
@property BOOL wifi,cell,vpn,stopFails;
@property int starts,stops;
@property NSArray *services;
@end
@implementation TestNetwork
- (void)refresh{}
- (BOOL)available{return YES;}
- (NSString*)error{return @"";}
- (NSDictionary*)snapshot{return @{@"wifiConnected":@(_wifi),@"cellularConnected":@(_cell),@"vpnConnected":@(_vpn),@"connectedVPNServiceIDs":_services?:@[],@"hotspotOn":@(radioOn),@"sharing":@{@"State":radioOn?@1023:@1022,@"UState":radioOn?@1023:@1022,@"InternalInterfaces":radioOn?@[@"bridge100"]:@[]}};}
- (BOOL)setHotspot:(BOOL)on error:(NSError**)error{[operations addObject:on?@"radioStart":@"radioStop"];if(!on&&_stopFails){if(error)*error=[NSError errorWithDomain:@"test" code:1 userInfo:@{NSLocalizedDescriptionKey:@"stop failed"}];return NO;}radioOn=on;if(on)_starts++;else _stops++;return YES;}
- (NSDictionary*)interfaceCounters{return @{};}
- (NSInteger)batteryPercent{return 100;}
- (BOOL)restoreBaseline:(NSDictionary*)baseline error:(NSError**)error{return YES;}
@end
@interface TestConnector:IHVPNConnector
@property BOOL pending;
@property int starts;
@property(copy) void(^completion)(NSDictionary*);
@property NSDictionary *failure;
@end
@implementation TestConnector
- (BOOL)supported{return YES;}
- (BOOL)busy{return _pending;}
- (NSDictionary*)state{return _failure?:@{@"busy":@(_pending)};}
- (BOOL)connectWithCompletion:(void(^)(NSDictionary*))completion{_pending=YES;_completion=completion;_starts++;return YES;}
- (void)cancel{_pending=NO;_completion=nil;}
- (void)recordFailure:(NSString*)message{_failure=@{@"phase":@"failed",@"error":message};}
- (void)finish:(NSDictionary*)result{void(^block)(NSDictionary*)=_completion;_completion=nil;_pending=NO;if(block)block(result);}
@end
@interface TestService:IHService
@property NSDictionary *binding;
@end
@implementation TestService
- (instancetype)init{return self;}
- (NSDictionary*)currentKernelVPNBinding{return _binding?:@{};}
- (NSDictionary*)sharingCapabilities{return @{@"liveSwitchReady":@YES,@"wifiSourceHookReady":@YES,@"wifiNativePrefixReady":@YES};}
- (NSDictionary*)startupHookReadiness{return @{@"ready":@YES};}
- (BOOL)captureNetworkBaseline:(NSError**)error{return YES;}
- (void)ensureLiveTimer{}
- (void)announce{}
- (void)record:(NSString*)type details:(NSDictionary*)details{}
- (void)sample{}
- (void)event{[self.network refresh];[self reconcileSharing];}
- (NSDictionary*)status{return @{@"ok":@YES,@"effectiveSource":[self effectiveSource],@"gateOpen":@(self.liveGateOpen)};}
@end
static int checks;
static void Check(BOOL value,const char *message){if(!value){fprintf(stderr,"FAIL %s\n",message);exit(1);}checks++;}
static NSDictionary *Binding(NSString *name){return @{@"interface":name,@"interfaceIndex":@(Index(name.UTF8String)),@"serviceID":@"11111111-1111-4111-8111-111111111111",@"ipv4addresses":@[@"198.18.0.1"],@"ipv6addresses":@[@"fd00:1234::1"],@"dnsServers":@[@"198.18.0.2"]};}
static void Tick(TestService *service){for(int i=0;i<5;i++){clockValue+=.5;[service event];}}
static TestService *Create(NSString *mode,NSString *directory){
 runtime=nil;radioOn=NO;ackMissing=NO;ackStale=NO;writeFails=NO;routeReady=YES;dualReady=YES;routeIndex=24;forwarding4=forwarding6=0;operations=[NSMutableArray new];
 natSource=@"2001:db8::1234";natSourcePresent=YES;natAckStale=NO;
 TestService *service=[TestService new];service.store=[[IHStore alloc]initWithDirectory:directory];[service.store updateConfig:@{@"source":mode,@"enabled":@YES,@"vpnIPv6":@YES,@"autoVPN":@NO} error:nil];
 TestNetwork *network=[TestNetwork new];network.wifi=YES;network.cell=YES;network.vpn=YES;network.services=@[Binding(@"utun7")[@"serviceID"]];service.network=network;service.binding=Binding(@"utun7");service.vpnConnector=[TestConnector new];return service;
}
int main(){@autoreleasepool{
 NSString *root=[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
 for(NSString *mode in @[@"auto",@"vpn"]){
  TestService *service=Create(mode,[root stringByAppendingPathComponent:mode]);TestNetwork *network=(id)service.network;
  Check([service usesLiveSharing],"自动与VPN均选择同一共享控制器");
  Check([[service request:@{@"command":@"start"}][@"ok"] boolValue],"共享请求可以启动");Tick(service);
  Check(radioOn&&service.liveGateOpen&&forwarding4==1&&forwarding6==1,"NAT44/NAT66回执就绪后开放双栈");
  gatewayPending=YES;Tick(service);
  Check(!service.liveGateOpen&&!service.sharingFailed&&radioOn,"网桥地址短暂未就绪时等待现有协调事件，不永久锁死共享请求");
  gatewayPending=NO;Tick(service);
  Check(service.liveGateOpen&&forwarding4&&forwarding6,"网桥地址恢复后自行继续放行，无需用户重新开关热点");
  NSString *prefix=service.liveIPv6Prefix,*nonce=service.liveNonce;int starts=network.starts,stops=network.stops;
  natSource=@"2001:db8::5678";ackMissing=YES;Tick(service);
  Check(!service.liveGateOpen&&![nonce isEqual:service.liveNonce]&&[service.liveNAT66Address isEqual:natSource],"同接口临时源地址轮换创建新代次，等待新NAT事务");
  Check(radioOn&&network.starts==starts&&network.stops==stops&&[prefix isEqual:service.liveIPv6Prefix],"临时源地址轮换不重建AP、内桥或客户端ULA");
  ackMissing=NO;natAckStale=YES;Tick(service);Check(!service.liveGateOpen,"新代次也不能接受旧源地址的NAT回执");
  natAckStale=NO;Tick(service);Check(service.liveGateOpen&&forwarding6==1,"新源地址NAT回执确认后恢复双栈");
  natSourcePresent=NO;Tick(service);Check(service.liveGateOpen&&forwarding4==1&&forwarding6==0&&!service.liveNAT66Address.length,"IPv6没有可用源地址时只暂停IPv6，保留IPv4和AP");
  natSource=@"2001:db8::9abc";natSourcePresent=YES;Tick(service);Check(service.liveGateOpen&&forwarding6==1&&[runtime[@"liveNAT66Address"] isEqual:natSource],"可用源地址恢复后重新提交NAT，不依赖热点重开");
  for(int i=0;i<4;i++){
   service.binding=nil;network.vpn=NO;network.services=@[];routeIndex=16;Tick(service);
   if([mode isEqual:@"vpn"])Check(!service.liveGateOpen&&forwarding4==0&&forwarding6==0&&[[service effectiveSource] isEqual:@"vpn"],"固定VPN断开后保留热点并关闭双栈，禁止直连回退");
   else Check(service.liveGateOpen&&[service.liveUpstream isEqual:@"en0"]&&forwarding6==1,"自动模式VPN断开后切回Wi-Fi双栈");
   Check(radioOn&&network.starts==starts&&network.stops==stops&&[prefix isEqual:service.liveIPv6Prefix],"断开VPN不重建AP且保留ULA");
   service.binding=Binding(i%2?@"utun8":@"utun7");network.vpn=YES;network.services=@[service.binding[@"serviceID"]];routeIndex=[service.binding[@"interfaceIndex"] unsignedIntValue];Tick(service);
   if(!(service.liveGateOpen&&[service.liveUpstream isEqual:service.binding[@"interface"]]&&forwarding4&&forwarding6))NSLog(@"debug mode=%@ loop=%d source=%@ upstream=%@ binding=%@ selected=%@ error=%@ failed=%d fwd=%d/%d",mode,i,[service effectiveSource],service.liveUpstream,service.binding,service.selectedIdentity,service.lastError,service.sharingFailed,forwarding4,forwarding6);
   Check(service.liveGateOpen&&[service.liveUpstream isEqual:service.binding[@"interface"]]&&forwarding4&&forwarding6,"VPN重新就绪后同一热点恢复双栈");
   Check(network.starts==starts&&network.stops==stops&&[prefix isEqual:service.liveIPv6Prefix],"改变隧道身份仍不重建无线会话");
  }
  nonce=service.liveNonce;
  for(int i=0;i<2;i++){
   Check([[service request:@{@"command":@"configure",@"config":@{@"vpnIPv6":@NO}}][@"ok"] boolValue],"运行期间可以关闭VPN IPv6");Tick(service);
   Check(service.liveGateOpen&&forwarding4==1&&forwarding6==0,"IPv6关闭不影响IPv4转发");
   nonce=service.liveNonce;ackMissing=YES;
   [service request:@{@"command":@"configure",@"config":@{@"vpnIPv6":@YES}}];Tick(service);
   Check(!service.liveGateOpen&&![nonce isEqual:service.liveNonce],"IPv6重新开放必须建立新代次并等待新的原生NAT提交回执");
   ackMissing=NO;Tick(service);
   Check(service.liveGateOpen&&forwarding6==1&&[prefix isEqual:service.liveIPv6Prefix]&&network.starts==starts,"IPv6新代次确认后恢复，保持同一AP及客户端前缀");
  }
  ackStale=YES;Tick(service);Check(!service.liveGateOpen&&!forwarding4&&!forwarding6&&radioOn,"旧NAT回执不能放行且不关闭热点");ackStale=NO;Tick(service);Check(service.liveGateOpen,"本轮回执恢复后可以继续转发");
  routeReady=NO;Tick(service);Check(!service.liveGateOpen&&!forwarding4&&!forwarding6&&radioOn,"当前出口路由失效时暂停双栈");routeReady=YES;Tick(service);
  network.wifi=NO;network.cell=NO;Tick(service);Check(!service.liveGateOpen&&radioOn,"底层上游全部丢失也保留无线会话");network.wifi=YES;network.cell=YES;Tick(service);Check(service.liveGateOpen,"底层上游恢复后继续共享");
  service.binding=nil;network.vpn=NO;network.services=@[];network.wifi=NO;routeIndex=3;Tick(service);
  Check([mode isEqual:@"vpn"]?!service.liveGateOpen:(service.liveGateOpen&&[service.liveUpstream isEqual:@"pdp_ip0"]&&forwarding6),"蜂窝可用时固定VPN仍暂停，自动模式则共享蜂窝双栈");
  [operations removeAllObjects];[service request:@{@"command":@"stop"}];
  Check(!radioOn&&!forwarding4&&!forwarding6&&!service.sharingRequested,"停止操作撤回出口并结束无线会话");
  Check([operations indexOfObject:@"gateClosed"]<[operations indexOfObject:@"radioStop"],"必须先撤权再停止AP");Tick(service);Check(!radioOn,"手动停止后状态通知不得自动重开");
 }
 TestService *service=Create(@"vpn",[root stringByAppendingPathComponent:@"connector"]);TestNetwork *network=(id)service.network;TestConnector *connector=(id)service.vpnConnector;
 [service.store updateConfig:@{@"autoVPN":@YES} error:nil];service.binding=nil;network.vpn=NO;network.services=@[];
 NSDictionary *reply=[service request:@{@"command":@"toggle"}];Check([reply[@"toggledTo"] boolValue]&&connector.pending&&!radioOn,"快捷切换保留目标回执，等待系统VPN时不先启动AP");
 [service request:@{@"command":@"start"}];Check(connector.starts==1,"等待期间重复开启不叠加VPN请求");
 NSMutableDictionary *other=[Binding(@"utun7") mutableCopy];other[@"serviceID"]=@"22222222-2222-4222-8222-222222222222";service.binding=other;network.vpn=YES;network.services=@[other[@"serviceID"]];Tick(service);[service request:@{@"command":@"start"}];Check(!radioOn&&connector.starts==1,"等待期间其他VPN先就绪不能绕过目标服务校验");
 [connector finish:@{@"ok":@YES,@"selectedServiceID":Binding(@"utun7")[@"serviceID"]}];Tick(service);Check(!radioOn&&!service.sharingRequested,"目标VPN校验失败后轮询不能自行启动其它隧道");
 service.binding=nil;network.vpn=NO;network.services=@[];[service request:@{@"command":@"start"}];
 void(^late)(NSDictionary*)=connector.completion;[service request:@{@"command":@"stop"}];late(@{@"ok":@YES,@"selectedServiceID":Binding(@"utun7")[@"serviceID"]});Tick(service);Check(!radioOn&&!service.sharingRequested,"停止后的迟到VPN完成回调不得重开热点");
 service.binding=nil;network.vpn=NO;network.services=@[];[service request:@{@"command":@"start"}];service.binding=Binding(@"utun7");network.vpn=YES;network.services=@[service.binding[@"serviceID"]];[connector finish:@{@"ok":@YES,@"selectedServiceID":service.binding[@"serviceID"]}];Tick(service);Check(radioOn&&service.liveGateOpen,"所选系统VPN连接成功后进入同一共享控制器");
 network.stopFails=YES;Check(![[service request:@{@"command":@"stop"}][@"ok"] boolValue]&&!service.liveGateOpen&&!forwarding4&&!forwarding6,"停止AP失败也必须保持撤权");Tick(service);Check(!service.liveGateOpen&&!forwarding4&&!forwarding6&&!service.sharingRequested,"关闭失败后的系统状态通知不能擅自恢复已撤回的请求");network.stopFails=NO;[service request:@{@"command":@"stop"}];
 [NSFileManager.defaultManager removeItemAtPath:root error:nil];printf("%d unified sharing service checks passed\n",checks);return 0;
}}
