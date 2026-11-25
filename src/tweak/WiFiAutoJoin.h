#pragma once
#import <objc/runtime.h>
#import "../common/IHWiFiAutoJoinPolicy.h"

// 所有系统入口均按类名/selector解析，不使用固件地址或对象字段偏移。
@interface NSObject (IHWiFiAutoJoinAPI)
+ (id)sharedInstance;
- (NSUInteger)misChannel;
- (NSUInteger)channel;
- (BOOL)isCarPlay;
- (BOOL)isAnyCallInProgress;
- (id)channels;
@end

typedef void(^IHWiFiScanReply)(NSError*,NSArray*,NSArray*);
typedef void(^IHWiFiScanHandler)(id,IHWiFiScanReply);
typedef struct {const void *allowed[64];NSUInteger count,remaining,accessPointChannel;} IHWiFiScanScope;
static _Thread_local IHWiFiScanScope IHWiFiCurrentScan;
static void(*IHWiFiOriginalScanSetter)(id,SEL,id);
static BOOL(*IHWiFiOriginalIs2GHz)(id,SEL);
static NSObject *IHWiFiAutoJoinLock;
static BOOL IHWiFiAutoJoinInstalled;
static BOOL IHWiFiAutoJoinUsesChannelMonitor;
static NSUInteger IHWiFiAutoJoinWrappers,IHWiFiAutoJoinScans,IHWiFiAutoJoinOverrides,IHWiFiAutoJoinCrossChannelOverrides;
static NSString *IHWiFiAutoJoinPath;
static NSString *IHWiFiAutoJoinFailure;

static void IHWiFiAutoJoinDiagnostic(void){
    NSDictionary *value;
    @synchronized(IHWiFiAutoJoinLock){value=@{@"packageVersion":@(IH_BUILD_VERSION),@"installed":@(IHWiFiAutoJoinInstalled),
        @"build":@"native-requested-channel-v3",@"wrappers":@(IHWiFiAutoJoinWrappers),@"scans":@(IHWiFiAutoJoinScans),
        @"filterOverrides":@(IHWiFiAutoJoinOverrides),@"crossChannelOverrides":@(IHWiFiAutoJoinCrossChannelOverrides),@"pid":@(getpid()),@"time":@(NSDate.date.timeIntervalSince1970),
        @"profile":IHWiFiAutoJoinUsesChannelMonitor?@"ap-state-monitor":@"native-scan-candidates",
        @"error":IHWiFiAutoJoinFailure?:@"",@"privateOffsets":@NO,@"manualAssociation":@NO};}
    IHNativeWriteRuntimeJSON(IHWiFiAutoJoinPath,value);
}
static IHWiFiScanScope IHWiFiAutoJoinScope(id parameters){
    IHWiFiScanScope scope={0};BOOL present=NO;NSString *failure=nil;
    NSDictionary *runtime=IHReadRuntime(&present,&failure);if(!runtime||![runtime[@"enabled"] boolValue])return scope;
    BOOL authorized=NO;
    if([runtime[@"liveSwitch"] isEqual:@1])authorized=IHLiveRuntime()!=nil;
    else if([runtime[@"source"] isEqual:@"vpn"])authorized=IH16ActiveSession()!=nil;
    else authorized=[runtime[@"source"] isEqual:@"wifi"]&&[runtime[@"upstream"] isEqual:@"en0"];
    if(!authorized)return scope;
    BOOL ap=NO,bridge=NO;struct ifaddrs *head=NULL;if(getifaddrs(&head))return scope;
    for(struct ifaddrs *p=head;p;p=p->ifa_next){
        if((p->ifa_flags&(IFF_UP|IFF_RUNNING))!=(IFF_UP|IFF_RUNNING))continue;
        if(!strncmp(p->ifa_name,"ap",2))ap=YES;
        if(!strncmp(p->ifa_name,"bridge",6)&&p->ifa_addr&&p->ifa_addr->sa_family==AF_INET){
            uint32_t address=ntohl(((struct sockaddr_in*)p->ifa_addr)->sin_addr.s_addr);
            if(address&&(address>>16)!=0xa9fe)bridge=YES;
        }
    }
    freeifaddrs(head);
    BOOL associated=[IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue];
    id monitor=[NSClassFromString(@"WiFiUserInteractionMonitor") sharedInstance];
    NSUInteger channel=0;
    if(IHWiFiAutoJoinUsesChannelMonitor){
        channel=[(id)[NSClassFromString(@"WiFiSoftApStateMonitor") sharedInstance] misChannel];
        if(!IHWiFiAutoJoinAllowed(runtime,authorized,ap,bridge,associated,[monitor isCarPlay],[monitor isAnyCallInProgress],channel))return scope;
    }else{
        // 旧系统没有AP信道getter；仅使用原生扫描请求中的合法2.4GHz对象，不猜测或缓存AP信道。
        if(!IHWiFiAutoJoinContextAllowed(runtime,authorized,ap,bridge,associated,[monitor isCarPlay],[monitor isAnyCallInProgress]))return scope;
    }
    scope.accessPointChannel=channel;
    NSArray *channels=[parameters channels];if(![channels isKindOfClass:NSArray.class]||channels.count>64)return scope;
    for(id entry in channels){
        if(![entry isKindOfClass:NSClassFromString(@"CWFChannel")])return (IHWiFiScanScope){0};
        // AP可能由驱动换到另一信道；保留原生请求已选的2.4GHz候选，不人为补信道或强制关联。
        if(IHWiFiAutoJoinScanChannelAllowed([entry channel],IHWiFiOriginalIs2GHz(entry,NSSelectorFromString(@"is2GHz"))))
            scope.allowed[scope.count++]=(__bridge const void*)entry;
    }
    if(scope.count)scope.remaining=channels.count;return scope;
}
static BOOL IHWiFiIs2GHz(id object,SEL selector){
    BOOL actual=IHWiFiOriginalIs2GHz(object,selector);
    if(!IHWiFiCurrentScan.remaining)return actual;
    IHWiFiCurrentScan.remaining--;
    if(actual)for(NSUInteger i=0;i<IHWiFiCurrentScan.count;i++)if(IHWiFiCurrentScan.allowed[i]==(__bridge const void*)object){
        // 只豁免原扫描回调对原生已选信道的排除。实际channel/flags和其他调用保持原值。
        @synchronized(IHWiFiAutoJoinLock){IHWiFiAutoJoinOverrides++;if(IHWiFiCurrentScan.accessPointChannel&&[object channel]!=IHWiFiCurrentScan.accessPointChannel)IHWiFiAutoJoinCrossChannelOverrides++;}return NO;
    }
    return actual;
}
static void IHWiFiSetScanHandler(id object,SEL selector,id value){
    if(!value){IHWiFiOriginalScanSetter(object,selector,value);return;}
    IHWiFiScanHandler original=[value copy];
    IHWiFiScanHandler wrapper=^(id parameters,IHWiFiScanReply reply){
        // 信道对象和参数均不改写；线程作用域在原生回调返回时立即撤销。
        IHWiFiScanScope previous=IHWiFiCurrentScan;IHWiFiCurrentScan=IHWiFiAutoJoinScope(parameters);
        BOOL managed=IHWiFiCurrentScan.count>0;
        if(managed)@synchronized(IHWiFiAutoJoinLock){IHWiFiAutoJoinScans++;}
        @try{original(parameters,reply);}
        @finally{IHWiFiCurrentScan=previous;}
        if(managed)IHWiFiAutoJoinDiagnostic();
    };
    IHWiFiOriginalScanSetter(object,selector,wrapper);
    @synchronized(IHWiFiAutoJoinLock){IHWiFiAutoJoinWrappers++;}IHWiFiAutoJoinDiagnostic();
}
static BOOL IHWiFiAutoJoinMethod(Class cls,NSString *name,unsigned count,const char *returnType){
    Method method=cls?class_getInstanceMethod(cls,NSSelectorFromString(name)):NULL;
    if(!method||method_getNumberOfArguments(method)!=count)return NO;
    char *type=method_copyReturnType(method);BOOL valid=type&&strchr(returnType,type[0]);free(type);return valid;
}
static BOOL IHInstallWiFiAutoJoin(void){
    IHWiFiAutoJoinLock=[NSObject new];IHWiFiAutoJoinPath=[IHRuntimeDirectory stringByAppendingPathComponent:@"wifi-autojoin.json"];
    Class manager=NSClassFromString(@"CWFAutoJoinManager"),channel=NSClassFromString(@"CWFChannel");
    Class monitor=NSClassFromString(@"WiFiSoftApStateMonitor"),interaction=NSClassFromString(@"WiFiUserInteractionMonitor");
    IHWiFiAutoJoinUsesChannelMonitor=monitor!=Nil;
    if(!IHWiFiAutoJoinMethod(manager,@"setScanForNetworksHandler:",3,"v")||
       !IHWiFiAutoJoinMethod(channel,@"is2GHz",2,"Bc")||!IHWiFiAutoJoinMethod(channel,@"channel",2,"QIC")||
       !IHWiFiAutoJoinMethod(NSClassFromString(@"CWFScanParameters"),@"channels",2,"@")||
       !IHWiFiAutoJoinMethod(interaction,@"isCarPlay",2,"Bc")||
       !IHWiFiAutoJoinMethod(interaction,@"isAnyCallInProgress",2,"Bc")||
       !IHWiFiAutoJoinMethod(object_getClass(interaction),@"sharedInstance",2,"@")||
       (monitor&&(!IHWiFiAutoJoinMethod(monitor,@"misChannel",2,"QIC")||!IHWiFiAutoJoinMethod(object_getClass(monitor),@"sharedInstance",2,"@")))){
        IHWiFiAutoJoinFailure=@"requiredNamedMethodUnavailable";IHWiFiAutoJoinDiagnostic();return NO;
    }
    void(*hook)(Class,SEL,IMP,IMP*)=dlsym(RTLD_DEFAULT,"MSHookMessageEx");if(!hook){IHWiFiAutoJoinFailure=@"hookRuntimeUnavailable";IHWiFiAutoJoinDiagnostic();return NO;}
    hook(channel,NSSelectorFromString(@"is2GHz"),(IMP)IHWiFiIs2GHz,(IMP*)&IHWiFiOriginalIs2GHz);
    hook(manager,NSSelectorFromString(@"setScanForNetworksHandler:"),(IMP)IHWiFiSetScanHandler,(IMP*)&IHWiFiOriginalScanSetter);
    IHWiFiAutoJoinInstalled=IHWiFiOriginalIs2GHz&&IHWiFiOriginalScanSetter;IHWiFiAutoJoinDiagnostic();return IHWiFiAutoJoinInstalled;
}
