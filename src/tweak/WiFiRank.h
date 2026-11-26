#pragma once
#import "../common/IHWiFiRankPolicy.h"
#include <stdatomic.h>

// 所有入口均按导出名称解析；不使用wifid内部对象布局、偏移或指令补丁。
static Boolean (*IHOriginalPrimaryRank)(const void *,int);
static CFStringRef (*IHInterfaceBSDName)(const void *);
static NSObject *IHWiFiRankLock;
static const void *IHWiFiRankInterface;
static BOOL IHWiFiRankInstalled,IHWiFiRankApplied;
static NSUInteger IHWiFiRankOverrides,IHWiFiRankRestorations;
static int IHWiFiRankNotification=-1;
static SCDynamicStoreRef IHWiFiRankStore;
static atomic_bool IHWiFiRankPreservedStartup;

static void IHWiFiRankDiagnostic(void){
    IHNativeWriteRuntimeJSON(IHWiFiRankStatePath,@{@"packageVersion":@(IH_BUILD_VERSION),@"build":@(IHSourcePolicyBuild),
        @"installed":@(IHWiFiRankInstalled),@"preservingWiFi":@(IHWiFiRankApplied),@"waitingForAccessPoint":@(IHWiFiRankInterface&&!IHWiFiRankApplied),
        @"overrides":@(IHWiFiRankOverrides),@"restorations":@(IHWiFiRankRestorations),
        @"pid":@(getpid()),@"time":@(NSDate.date.timeIntervalSince1970)});
}
// 0为原生策略，1为等待AP，2为真实并发上游，3为保留Never请求等待Wi-Fi地址。
static unsigned IHWiFiRankContext(void){
    BOOL present=NO;NSString *failure=nil;NSDictionary *runtime=IHReadRuntime(&present,&failure);
    if(!runtime||![runtime[@"enabled"] boolValue])return NO;
    struct ifaddrs *head=NULL;if(getifaddrs(&head))return NO;BOOL accessPoint=NO;
    for(struct ifaddrs *p=head;p;p=p->ifa_next){
        if(!p->ifa_name||(p->ifa_flags&(IFF_UP|IFF_RUNNING))!=(IFF_UP|IFF_RUNNING))continue;
        const char *name=p->ifa_name;if(name[0]!='a'||name[1]!='p'||name[2]<'0'||name[2]>'9')continue;
        const char *suffix=name+2;while(*suffix>='0'&&*suffix<='9')suffix++;
        if(!*suffix){accessPoint=YES;break;}
    }
    freeifaddrs(head);
    BOOL wifiReady=IHUpstreamReady(@"en0")&&[IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue];
    BOOL vpnAuthorized=NO;
    if([runtime[@"liveSwitch"] isEqual:@1])vpnAuthorized=IHLiveRuntime()!=nil;
    if(!IHWiFiRankSourceAuthorized(runtime,@"en0",vpnAuthorized))return 0;
    BOOL requested=[IHKernelVPNStore(@"com.apple.MobileInternetSharing")[@"UState"] isEqual:@1023];
    if(!wifiReady)return accessPoint||requested?3:0;
    if(accessPoint)return 2;
    return requested?1:0;
}
static BOOL IHWiFiRankRestore(void){
    if(!IHWiFiRankInterface)return YES;
    BOOL stopped=[IHKernelVPNStore(@"com.apple.MobileInternetSharing")[@"UState"] isEqual:@1022];
    BOOL preserve=atomic_load(&IHWiFiRankPreservedStartup)&&stopped&&IHUpstreamReady(@"en0")&&
        [IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue];
    // iOS15 启动保护保留了真实 STA；关闭 AP 后不能在同一个控制对象上遗留 Never 断言。
    if((IHWiFiRankApplied||preserve)&&!IHOriginalPrimaryRank(IHWiFiRankInterface,preserve?IHWiFiRankDefault:IHWiFiRankNever))return NO;
    if(stopped)atomic_store(&IHWiFiRankPreservedStartup,false);
    CFRelease(IHWiFiRankInterface);IHWiFiRankInterface=NULL;if(IHWiFiRankApplied)IHWiFiRankRestorations++;IHWiFiRankApplied=NO;IHWiFiRankDiagnostic();return YES;
}
static void IHWiFiRankReconcile(void){@autoreleasepool{@synchronized(IHWiFiRankLock){
    if(!IHWiFiRankInterface)return;
    unsigned context=IHWiFiRankContext();
    if(!context)IHWiFiRankRestore();
    else if(context==3&&IHWiFiRankApplied&&IHOriginalPrimaryRank(IHWiFiRankInterface,IHWiFiRankNever)){
        // 掉线时撤回默认排序但保留同一个原生接口引用；地址恢复通知可重新收敛。
        IHWiFiRankApplied=NO;IHWiFiRankRestorations++;IHWiFiRankDiagnostic();
    }
    else if(context==2&&!IHWiFiRankApplied&&IHOriginalPrimaryRank(IHWiFiRankInterface,IHWiFiRankDefault)){
        IHWiFiRankApplied=YES;IHWiFiRankOverrides++;IHWiFiRankDiagnostic();
    }
}}}
static void IHWiFiRankChanged(SCDynamicStoreRef store,CFArrayRef changes,void *context){IHWiFiRankReconcile();}
static Boolean IHSetWiFiPrimaryRank(const void *interface,int rank){@autoreleasepool{
    if(!IHInterfaceBSDName||![( __bridge NSString*)IHInterfaceBSDName(interface) isEqual:@"en0"])return IHOriginalPrimaryRank(interface,rank);
    @synchronized(IHWiFiRankLock){
        if(IHWiFiRankInterface&&IHWiFiRankInterface!=interface&&!IHWiFiRankRestore())return IHOriginalPrimaryRank(interface,rank);
        unsigned context=rank==IHWiFiRankNever?IHWiFiRankContext():0;
        BOOL preserve=context==2;
        Boolean result=IHOriginalPrimaryRank(interface,preserve?IHWiFiRankDefault:rank);
        if(result){
            if(context){if(!IHWiFiRankInterface)IHWiFiRankInterface=CFRetain(interface);if(preserve)IHWiFiRankOverrides++;IHWiFiRankApplied=preserve;}
            else if(IHWiFiRankInterface){CFRelease(IHWiFiRankInterface);IHWiFiRankInterface=NULL;if(IHWiFiRankApplied)IHWiFiRankRestorations++;IHWiFiRankApplied=NO;}
            IHWiFiRankDiagnostic();
        }
        return result;
    }
}}
static BOOL IHInstallWiFiRank(void (*hook)(void*,void*,void**)){
    void *image=dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",RTLD_NOW);
    void *target=image?dlsym(image,"SCNetworkInterfaceSetPrimaryRank"):NULL;
    IHInterfaceBSDName=image?dlsym(image,"SCNetworkInterfaceGetBSDName"):NULL;
    SCDynamicStoreRef(*create)(CFAllocatorRef,CFStringRef,SCDynamicStoreCallBack,SCDynamicStoreContext*)=image?dlsym(image,"SCDynamicStoreCreate"):NULL;
    Boolean(*keys)(SCDynamicStoreRef,CFArrayRef,CFArrayRef)=image?dlsym(image,"SCDynamicStoreSetNotificationKeys"):NULL;
    Boolean(*queue)(SCDynamicStoreRef,dispatch_queue_t)=image?dlsym(image,"SCDynamicStoreSetDispatchQueue"):NULL;
    if(!hook||!target||!IHInterfaceBSDName||!create||!keys||!queue)return NO;
    IHWiFiRankLock=[NSObject new];dispatch_queue_t observer=dispatch_queue_create("com.newbie.ioshotspot.wifi-rank",DISPATCH_QUEUE_SERIAL);
    IHWiFiRankStore=create(NULL,CFSTR("iOSHotspot WiFi rank lifecycle"),IHWiFiRankChanged,NULL);
    if(!IHWiFiRankStore)return NO;
    if(!keys(IHWiFiRankStore,(__bridge CFArrayRef)@[@"com.apple.MobileInternetSharing"],(__bridge CFArrayRef)@[@"State:/Network/Interface/(en0|ap[0-9]+)/.*"])||
       !queue(IHWiFiRankStore,observer)){CFRelease(IHWiFiRankStore);IHWiFiRankStore=NULL;return NO;}
    if(notify_register_dispatch("com.newbie.ioshotspot.changed",&IHWiFiRankNotification,observer,^(int token){IHWiFiRankReconcile();})!=NOTIFY_STATUS_OK){
        queue(IHWiFiRankStore,NULL);CFRelease(IHWiFiRankStore);IHWiFiRankStore=NULL;return NO;
    }
    hook(target,(void*)IHSetWiFiPrimaryRank,(void**)&IHOriginalPrimaryRank);
    IHWiFiRankInstalled=IHOriginalPrimaryRank!=NULL;IHWiFiRankDiagnostic();return IHWiFiRankInstalled;
}
