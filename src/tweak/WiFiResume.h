#pragma once
#import "../common/IHWiFiResume.h"
#import "../common/IHWiFiResumeOperation.h"

static int (*IHResumeBind)(void*,CFStringRef);
static int (*IHResumeClose)(void*);
static int (*IHResumeOpen)(void**);
static int (*IHResumeAssociate)(void*,CFDictionaryRef,CFStringRef);
static int (*IHResumeScan)(void*,CFDictionaryRef);
static int (*IHResumeCopyCurrentNetwork)(void*,CFDictionaryRef*);
static CFTypeRef (*IHResumeNetworkCreate)(CFAllocatorRef,CFDictionaryRef);
static CFStringRef (*IHResumeNetworkCopyPassword)(CFTypeRef);
static Boolean (*IHResumeNetworkRequiresPassword)(CFTypeRef);
static SCDynamicStoreRef IHResumeStore;
static dispatch_source_t IHResumeWarmTimer;
static NSObject *IHResumeLock;
static CFDictionaryRef IHResumeParameters;
static CFStringRef IHResumePassword;
static BOOL IHResumeInstalled;
static NSUInteger IHResumeRequests,IHResumeAttempts;
static int IHResumeLastResult;
static int IHResumeLastScan;
static NSUInteger IHResumeScans,IHResumeTimeouts;
static NSString *IHResumePhase=@"idle";
static IHWiFiResumeOperation *IHResumeOperation;
static atomic_uint IHResumeGeneration;
static dispatch_queue_t IHResumeQueue;
static int IHResumeToken=-1,IHResumeCancelToken=-1;
static int IHResumeTargetToken=-1;

static uint64_t IHWiFiResumeRecordFingerprint(CFDictionaryRef parameters) {
    if(!parameters||CFGetTypeID(parameters)!=CFDictionaryGetTypeID())return 0;
    CFTypeRef name=CFDictionaryGetValue(parameters,CFSTR("SSID"));
    if(!name)name=CFDictionaryGetValue(parameters,CFSTR("SSID_STR"));
    return IHWiFiResumeFingerprint((__bridge id)name);
}
static void IHWiFiResumeCache(CFDictionaryRef parameters,CFStringRef password,BOOL onlyIfEmpty) {
    if(!IHWiFiResumeRecordFingerprint(parameters)||
       (password&&CFGetTypeID(password)!=CFStringGetTypeID()))return;
    @synchronized(IHResumeLock){
        if(onlyIfEmpty&&IHResumeParameters)return;
        CFDictionaryRef copy=CFDictionaryCreateCopy(NULL,parameters);
        if(!copy)return;
        CFStringRef secret=password?(CFStringRef)CFRetain(password):NULL;
        if(IHResumeParameters)CFRelease(IHResumeParameters);
        if(IHResumePassword)CFRelease(IHResumePassword);
        IHResumeParameters=copy;IHResumePassword=secret;
        if(IHResumeTargetToken>=0)notify_set_state(IHResumeTargetToken,IHWiFiResumeRecordFingerprint(copy));
    }
}

static void IHWiFiResumeDiagnostic(void) {
    NSDictionary *value;
    @synchronized(IHResumeLock){value=@{@"packageVersion":@(IH_BUILD_VERSION),@"installed":@(IHResumeInstalled),
        @"cacheReady":@(IHResumeParameters!=NULL),@"requests":@(IHResumeRequests),@"attempts":@(IHResumeAttempts),
        @"lastResult":@(IHResumeLastResult),@"lastScanResult":@(IHResumeLastScan),@"pid":@(getpid()),@"privateOffsets":@NO,@"driverHooks":@NO,
        @"build":@"async-resume-v3",@"phase":IHResumePhase,@"scanRequests":@(IHResumeScans),@"timeouts":@(IHResumeTimeouts),@"deadlineSeconds":@8};}
    IHNativeWriteRuntimeJSON(IHWiFiResumeStatePath,value);
}
static void IHWiFiResumeClearCache(void) {
    @synchronized(IHResumeLock){
        if(IHResumeParameters)CFRelease(IHResumeParameters);IHResumeParameters=NULL;
        if(IHResumePassword)CFRelease(IHResumePassword);IHResumePassword=NULL;
        if(IHResumeTargetToken>=0)notify_set_state(IHResumeTargetToken,0);
    }
    IHWiFiResumeDiagnostic();notify_post(IHWiFiResumeCacheNotification);
}
static void IHWiFiResumeWarmCurrentNetwork(void) {
    @autoreleasepool{
        if(!IHUpstreamReady(@"en0")||![IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue])return;
        // 直接读取驱动当前网络；不在wifid中创建会向自身同步查询的MobileWiFi客户端。
        void *handle=NULL;CFDictionaryRef parameters=NULL;
        int result=IHResumeOpen(&handle);
        if(!result&&handle){
            result=IHResumeBind(handle,CFSTR("en0"));
            if(!result)result=IHResumeCopyCurrentNetwork(handle,&parameters);
            IHResumeClose(handle);
        }
        if(result||!parameters){if(parameters)CFRelease(parameters);return;}
        if(!IHWiFiResumeRecordFingerprint(parameters)){CFRelease(parameters);IHWiFiResumeClearCache();return;}
        CFTypeRef network=IHResumeNetworkCreate(NULL,parameters);
        if(!network){CFRelease(parameters);IHWiFiResumeClearCache();return;}
        CFStringRef secret=IHResumeNetworkCopyPassword(network);
        BOOL ready=secret||!IHResumeNetworkRequiresPassword(network);
        if(ready)IHWiFiResumeCache(parameters,secret,NO);
        else IHWiFiResumeClearCache();
        if(secret)CFRelease(secret);CFRelease(network);CFRelease(parameters);
        IHWiFiResumeDiagnostic();if(ready)notify_post(IHWiFiResumeCacheNotification);
    }
}
static void IHWiFiResumeNetworkChanged(SCDynamicStoreRef store,CFArrayRef changes,void *context) {
    IHWiFiResumeWarmCurrentNetwork();
}
static NSDictionary *IHWiFiResumeScanOptions(CFDictionaryRef parameters) {
    // 控制中心关闭或缓存过期后，驱动可能已没有目标BSS。扫描原上游的原生信道，不能直接依赖旧缓存。
    id channel=(__bridge id)CFDictionaryGetValue(parameters,CFSTR("CHANNEL"));
    id flags=(__bridge id)CFDictionaryGetValue(parameters,CFSTR("CHANNEL_FLAGS"));
    if(![channel isKindOfClass:NSNumber.class]||![flags isKindOfClass:NSNumber.class])return nil;
    return @{@"SCAN_CHANNELS":@[@{@"CHANNEL":channel,@"CHANNEL_FLAGS":flags}],
        @"SCAN_TYPE":@1,@"SCAN_BSS_TYPE":@3,@"SCAN_NUM_SCANS":@1,@"SCAN_MAXAGE":@0,
        @"SCAN_FLAGS":@0,@"SCAN_PHY_MODE":@1,@"SCAN_MERGE":@YES,@"SCAN_INC_BSS_LIST":@YES};
}
static BOOL IHWiFiResumeContext(void) {
    NSDictionary *runtime=IHLiveRuntime();
    // USB仍在共享时无线AP可以休眠；按系统发布的真实共享桥判断，不能要求AP始终运行。
    return IHWiFiResumeContextAllowed(runtime,IHLiveBridgeInventory().count>0);
}
static void IHWiFiResumeBegin(unsigned generation) {
    @autoreleasepool{
        if(generation!=atomic_load(&IHResumeGeneration))return;
        if(IHResumeOperation){[IHResumeOperation cancel];IHResumeOperation=nil;}
        if(generation!=atomic_load(&IHResumeGeneration)||!IHWiFiResumeContext())return;
        CFDictionaryRef parameters=NULL;CFStringRef password=NULL;
        @synchronized(IHResumeLock){
            if(IHResumeParameters)parameters=(CFDictionaryRef)CFRetain(IHResumeParameters);
            if(IHResumePassword)password=(CFStringRef)CFRetain(IHResumePassword);
        }
        if(!parameters){if(password)CFRelease(password);@synchronized(IHResumeLock){IHResumePhase=@"failed";IHResumeLastResult=ENOENT;}IHWiFiResumeDiagnostic();return;}
        IHWiFiResumeDriver driver={IHResumeOpen,IHResumeBind,IHResumeClose,IHResumeScan,IHResumeAssociate};
        IHWiFiResumeOperation *operation=[[IHWiFiResumeOperation alloc]initWithQueue:IHResumeQueue driver:driver parameters:(__bridge NSDictionary *)parameters password:(__bridge NSString *)password scanOptions:IHWiFiResumeScanOptions(parameters)];
        CFRelease(parameters);if(password)CFRelease(password);
        operation.context=^BOOL{return generation==atomic_load(&IHResumeGeneration)&&IHWiFiResumeContext();};
        operation.connected=^BOOL{return IHUpstreamReady(@"en0")&&[IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue];};
        operation.linkActive=^BOOL{return [IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue];};
        operation.changed=^(NSString *phase,int result,int scanResult,BOOL scan,BOOL attempt){
            @synchronized(IHResumeLock){IHResumePhase=phase;IHResumeLastResult=result;IHResumeLastScan=scanResult;IHResumeScans+=scan;IHResumeAttempts+=attempt;if([phase isEqual:@"timedOut"])IHResumeTimeouts++;}
            IHWiFiResumeDiagnostic();
        };
        __weak IHWiFiResumeOperation *weakOperation=operation;
        operation.completed=^{if(IHResumeOperation==weakOperation)IHResumeOperation=nil;};
        IHResumeOperation=operation;[operation start];
    }
}
static void *IHWiFiResumeSymbol(void *image,const char *name) {
    void *target=image?dlsym(image,name):NULL;Dl_info info={0};
    if(!target||!dladdr(target,&info)||!info.dli_fname)return NULL;
    return !strcmp(info.dli_fname,"/usr/sbin/wifid")||
        !strcmp(info.dli_fname,"/System/Library/PrivateFrameworks/IO80211.framework/IO80211")?target:NULL;
}
static BOOL IHInstallWiFiResume(void) {
    IHResumeLock=[NSObject new];
    const char *images[]={NULL,"/System/Library/PrivateFrameworks/IO80211.framework/IO80211"};
    for(unsigned i=0;i<2;i++){
        void *image=dlopen(images[i],RTLD_NOW);
        IHResumeOpen=IHWiFiResumeSymbol(image,"Apple80211Open");
        IHResumeBind=IHWiFiResumeSymbol(image,"Apple80211BindToInterface");
        IHResumeClose=IHWiFiResumeSymbol(image,"Apple80211Close");
        IHResumeAssociate=IHWiFiResumeSymbol(image,"Apple80211AssociateAsync");
        IHResumeScan=IHWiFiResumeSymbol(image,"Apple80211ScanAsync");
        IHResumeCopyCurrentNetwork=IHWiFiResumeSymbol(image,"Apple80211CopyCurrentNetwork");
        if(IHResumeOpen&&IHResumeBind&&IHResumeClose&&IHResumeAssociate&&IHResumeScan&&IHResumeCopyCurrentNetwork)break;
    }
    void *wifi=dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi",RTLD_NOW);
    IHResumeNetworkCreate=wifi?dlsym(wifi,"WiFiNetworkCreate"):NULL;
    IHResumeNetworkCopyPassword=wifi?dlsym(wifi,"WiFiNetworkCopyPassword"):NULL;
    IHResumeNetworkRequiresPassword=wifi?dlsym(wifi,"WiFiNetworkRequiresPassword"):NULL;
    if(!IHResumeOpen||!IHResumeBind||!IHResumeClose||!IHResumeAssociate||!IHResumeScan||!IHResumeCopyCurrentNetwork||
       !IHResumeNetworkCreate||!IHResumeNetworkCopyPassword||!IHResumeNetworkRequiresPassword){IHWiFiResumeDiagnostic();return NO;}
    if(notify_register_check(IHWiFiResumeTargetNotification,&IHResumeTargetToken)!=NOTIFY_STATUS_OK){IHWiFiResumeDiagnostic();return NO;}
    // 关联入口可能只是很短的原生转接函数，不能为缓存参数改写其指令。
    IHResumeQueue=dispatch_queue_create("com.newbie.ioshotspot.wifi-resume",DISPATCH_QUEUE_SERIAL);
    void *sc=dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",RTLD_NOW);
    SCDynamicStoreRef(*create)(CFAllocatorRef,CFStringRef,SCDynamicStoreCallBack,SCDynamicStoreContext*)=sc?dlsym(sc,"SCDynamicStoreCreate"):NULL;
    Boolean(*keys)(SCDynamicStoreRef,CFArrayRef,CFArrayRef)=sc?dlsym(sc,"SCDynamicStoreSetNotificationKeys"):NULL;
    Boolean(*queue)(SCDynamicStoreRef,dispatch_queue_t)=sc?dlsym(sc,"SCDynamicStoreSetDispatchQueue"):NULL;
    if(!create||!keys||!queue){IHWiFiResumeDiagnostic();return NO;}
    IHResumeStore=create(NULL,CFSTR("iOSHotspot WiFi resume lifecycle"),IHWiFiResumeNetworkChanged,NULL);
    if(!IHResumeStore||!keys(IHResumeStore,(__bridge CFArrayRef)@[@"State:/Network/Interface/en0/Link",@"State:/Network/Interface/en0/IPv4",@"State:/Network/Interface/en0/AirPort"],NULL)||
       !queue(IHResumeStore,IHResumeQueue)){if(IHResumeStore){CFRelease(IHResumeStore);IHResumeStore=NULL;}IHWiFiResumeDiagnostic();return NO;}
    dispatch_queue_t events=dispatch_queue_create("com.newbie.ioshotspot.wifi-resume-events",DISPATCH_QUEUE_SERIAL);
    int cancel=notify_register_dispatch(IHWiFiResumeCancelNotification,&IHResumeCancelToken,events,^(int token){
        atomic_fetch_add(&IHResumeGeneration,1);
        dispatch_async(IHResumeQueue,^{[IHResumeOperation cancel];IHResumeOperation=nil;});
    });
    int resume=notify_register_dispatch(IHWiFiResumeNotification,&IHResumeToken,events,^(int token){
        unsigned generation=atomic_fetch_add(&IHResumeGeneration,1)+1;
        if(!IHWiFiResumeContext())return;
        @synchronized(IHResumeLock){IHResumeRequests++;IHResumePhase=@"requested";IHResumeLastResult=EINPROGRESS;}
        IHWiFiResumeDiagnostic();
        // 先给系统用户自动加入请求一个调度窗口，避免与原生关联同时争抢驱动。
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),IHResumeQueue,^{IHWiFiResumeBegin(generation);});
    });
    IHResumeInstalled=cancel==NOTIFY_STATUS_OK&&resume==NOTIFY_STATUS_OK;
    if(IHResumeInstalled){
        IHResumeWarmTimer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,IHResumeQueue);
        dispatch_source_set_timer(IHResumeWarmTimer,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),5*NSEC_PER_SEC,100*NSEC_PER_MSEC);
        dispatch_source_set_event_handler(IHResumeWarmTimer,^{BOOL missing;@synchronized(IHResumeLock){missing=IHResumeParameters==NULL;}if(missing)IHWiFiResumeWarmCurrentNetwork();});
        dispatch_resume(IHResumeWarmTimer);
    }
    IHWiFiResumeDiagnostic();return IHResumeInstalled;
}
