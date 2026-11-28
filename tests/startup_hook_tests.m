#import <Foundation/Foundation.h>
#import "../src/common/IHSharingRuntime.h"
#import "../src/daemon/IHVPNMemory.h"

// 使用真实请求分发及校验代码，仅替换模块状态和系统网络操作。
static NSMutableDictionary *states;
static NSMutableSet *readPaths;
static NSDictionary *memoryState;
static int memoryReads;
static NSDictionary *ReadState(NSString *path, NSDictionary **failure) {
    [readPaths addObject:path];
    if (!states[path] && failure) *failure = @{@"check":@"open", @"errno":@ENOENT};
    return states[path];
}
static BOOL Process(pid_t pid, const char *name) {
    return (pid == 1001 && !strcmp(name, "wifid")) || (pid == 1002 && !strcmp(name, "UserEventAgent")) || (pid == 1003 && !strcmp(name, "misd"));
}
static NSDictionary *Memory(void) { memoryReads++; return memoryState; }
#define IHNativeReadJSONChecked ReadState
#define IHNativeProcess Process
#define IHVPNMemorySnapshot Memory
#define main IHProductionMain
#import "../src/daemon/main.m"
#undef main

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wincomplete-implementation"
@implementation IHNetwork @end
#pragma clang diagnostic pop
@interface TestNetwork : IHNetwork
@property BOOL radio;
@property int starts, stops;
@end
@implementation TestNetwork
- (void)refresh {}
- (NSDictionary *)snapshot { return @{@"hotspotOn":@(_radio), @"sharing":@{@"State":_radio ? @1023 : @1022, @"UState":_radio ? @1023 : @1022, @"InternalInterfaces":@[]}}; }
- (BOOL)setHotspot:(BOOL)on error:(NSError **)error { _radio=on; if(on)_starts++; else _stops++; return YES; }
@end
@interface TestService : IHService
@property int policyWrites, runtimeWrites;
@end
@implementation TestService
- (instancetype)init { return self; }
- (void)event {}
- (void)sample {}
- (void)record:(NSString *)type details:(NSDictionary *)details {}
- (NSDictionary *)status { return @{@"ok":@YES, @"enabled":self.store.config[@"enabled"], @"hotspotOn":@(((TestNetwork *)self.network).radio)}; }
- (BOOL)captureNetworkBaseline:(NSError **)error { return YES; }
- (BOOL)syncNativeSourcePolicy:(NSError **)error { self.policyWrites++; return YES; }
- (BOOL)writeSharingRuntimeEnabled:(BOOL)enabled error:(NSError **)error { self.runtimeWrites++; return YES; }
@end

static int checks;
static void Check(BOOL value, NSString *message) { checks++; if(!value){NSLog(@"FAIL %@",message);exit(1);} }
static void ReadyStates(void) {
    NSDictionary *common=@{@"packageVersion":@(IH_BUILD_VERSION), @"hookInstalled":@YES, @"installed":@YES, @"interactionReady":@YES,
                           @"ready":@YES, @"familyGuardReady":@YES, @"wifiPrefixReady":@YES, @"liveSwitchReady":@YES};
    states=[NSMutableDictionary new]; readPaths=[NSMutableSet new]; memoryReads=0;
    NSArray *paths=@[IHSourceHookPath, IHUSBSourceHookPath, IHSharingHookStatePath, IHWiFiRankStatePath, [IHRuntimeDirectory stringByAppendingPathComponent:@"wifi-autojoin.json"]];
    NSArray *pids=@[@1001,@1002,@1003,@1001,@1001];
    for(NSUInteger index=0;index<paths.count;index++){NSMutableDictionary *state=[common mutableCopy];state[@"pid"]=pids[index];states[paths[index]]=state;}
    memoryState=@{@"installed":@YES, @"supported":@YES, @"pid":@1004, @"error":@""};
}
static TestService *Service(NSString *root) {
    TestService *service=[TestService new];service.store=[[IHStore alloc]initWithDirectory:[root stringByAppendingPathComponent:NSUUID.UUID.UUIDString]];
    service.network=[TestNetwork new];return service;
}
int main(void) { @autoreleasepool {
    NSString *root=[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    ReadyStates(); TestService *service=Service(root);
    NSDictionary *ready=[service startupHookReadiness];
    Check([ready[@"ready"] boolValue] && [ready[@"checks"] count]==6, @"六项必需模块完整通过");
    Check(readPaths.count==5 && memoryReads==1, @"所有文件状态及内存模块均完成采集");
    Check([[service request:@{@"command":@"enable"}][@"ok"] boolValue] && service.policyWrites==1, @"全部通过后启用管理");
    Check([[service request:@{@"command":@"start"}][@"ok"] boolValue] && ((TestNetwork *)service.network).starts==1, @"开启热点时再次校验并执行真实请求分发");

    NSArray *paths=@[IHSourceHookPath, IHUSBSourceHookPath, IHSharingHookStatePath, IHWiFiRankStatePath, [IHRuntimeDirectory stringByAppendingPathComponent:@"wifi-autojoin.json"]];
    for(NSUInteger index=0;index<6;index++){
        ReadyStates(); service=Service(root);
        if(index<5)[states removeObjectForKey:paths[index]];
        else memoryState=@{@"installed":@NO, @"supported":@NO, @"pid":@1004, @"error":@"memorystatus_control Hook 未安装成功"};
        NSDictionary *failure=[service request:@{@"command":@"enable"}];
        Check(![failure[@"ok"] boolValue] && ![service.store.config[@"enabled"] boolValue] && !service.policyWrites, @"任一模块失败都不会提前启用或发布策略");
        Check([failure[@"hookReadiness"][@"checks"] count]==6 && readPaths.count==5 && memoryReads==1, @"单项失败仍检查其余所有模块");
        Check([failure[@"error"] containsString:@"开启上述服务的插件注入"] && [failure[@"error"] containsString:@"不要"] && [failure[@"error"] containsString:@"重启用户空间"], @"提示明确注入、取消屏蔽及重启用户空间");
        [service.store updateConfig:@{@"enabled":@YES} error:nil];
        Check(![[service request:@{@"command":@"start"}][@"ok"] boolValue] && !((TestNetwork *)service.network).starts && !service.runtimeWrites, @"开启失败不触碰热点或运行授权");
        Check(![[service request:@{@"command":@"toggle"}][@"ok"] boolValue], @"快捷切换到开启同样执行完整校验");
        ((TestNetwork *)service.network).radio=YES;
        int reads=memoryReads;
        Check([[service request:@{@"command":@"toggle"}][@"ok"] boolValue] && !((TestNetwork *)service.network).radio && memoryReads==reads, @"关闭热点不被模块校验阻挡");
        Check([[service request:@{@"command":@"disable"}][@"ok"] boolValue] && ![service.store.config[@"enabled"] boolValue], @"模块失效时仍可停用管理");
        ReadyStates();
        Check([[service request:@{@"command":@"enable"}][@"ok"] boolValue], @"恢复模块后重新采集，不缓存上次失败");
    }
    ReadyStates(); [states removeAllObjects]; memoryState=@{@"installed":@NO,@"supported":@NO,@"error":@"未收到模块就绪通知"};
    service=Service(root); NSDictionary *failure=[service request:@{@"command":@"enable"}];
    Check([failure[@"hookReadiness"][@"checks"] count]==6 && readPaths.count==5 && memoryReads==1, @"同时失败仍完整采集全部六项");
    for(NSString *name in @[@"wifid",@"UserEventAgent",@"misd",@"runningboardd",@"Wi-Fi 来源 Hook",@"USB 来源 Hook",@"热点共享 Hook",@"Wi-Fi 排序 Hook",@"Wi-Fi 自动加入 Hook",@"VPN 内存 Hook"])
        Check([failure[@"error"] containsString:name], @"失败提示包含每个模块及对应服务进程");
    NSDictionary *report=[service request:@{@"command":@"report"}];
    NSDictionary *decoded=[NSJSONSerialization JSONObjectWithData:[report[@"report"] dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    Check([decoded[@"startupHooks"][@"checks"] count]==6, @"复制诊断报告保留全部逐项结果");
    ReadyStates(); states[IHSourceHookPath][@"packageVersion"]=@"old";
    states[IHWiFiRankStatePath][@"installed"]=@NO;states[paths[4]][@"interactionReady"]=@NO;
    NSDictionary *mixed=[service startupHookReadiness];
    Check(![mixed[@"ready"] boolValue] && [mixed[@"error"] containsString:@"版本不匹配"] && [mixed[@"error"] containsString:@"排序 Hook 未安装成功"] && [mixed[@"error"] containsString:@"交互状态接口未就绪"], @"同时显示版本及多个能力失败原因");
    int savedError=dup(STDERR_FILENO);
    NSString *log=[root stringByAppendingPathComponent:@"service.log"];
    FILE *file=freopen(log.fileSystemRepresentation,"w",stderr);Check(file!=NULL,@"日志输出可捕获");
    IHLogStartupHookReadiness(mixed,@"enable");fflush(stderr);dup2(savedError,STDERR_FILENO);close(savedError);
    NSString *text=[NSString stringWithContentsOfFile:log encoding:NSUTF8StringEncoding error:nil];
    Check([[text componentsSeparatedByString:@"Hook 校验[enable]"] count]==7, @"后台日志逐项写入全部六项结果");
    Check([text containsString:@"通过"] && [text containsString:@"失败"] && [text containsString:@"重启用户空间"], @"日志同时记录通过、失败及恢复提示");
    [NSFileManager.defaultManager removeItemAtPath:root error:nil];
    printf("%d startup hook checks passed\n",checks);return 0;
} }
