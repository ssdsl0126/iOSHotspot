#pragma once
#import "../common/IHWiFiResume.h"

static int (*IHResumeOriginalAssociate)(void*,CFDictionaryRef,CFStringRef);
static int (*IHResumeOriginalBind)(void*,CFStringRef);
static int (*IHResumeOriginalClose)(void*);
static int (*IHResumeOpen)(void**);
static int (*IHResumeAssociate)(void*,CFDictionaryRef,CFStringRef);
static int (*IHResumeScan)(void*,CFArrayRef*,CFDictionaryRef);
static NSObject *IHResumeLock;
static NSMutableSet<NSValue*> *IHResumeStationHandles;
static CFDictionaryRef IHResumeParameters;
static CFStringRef IHResumePassword;
static BOOL IHResumeInstalled;
static NSUInteger IHResumeRequests,IHResumeAttempts;
static int IHResumeLastResult;
static int IHResumeLastScan;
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
        @"lastResult":@(IHResumeLastResult),@"lastScanResult":@(IHResumeLastScan),@"pid":@(getpid()),@"privateOffsets":@NO};}
    IHNativeWriteRuntimeJSON(IHWiFiResumeStatePath,value);
}
static int IHWiFiResumeBind(void *handle,CFStringRef name) {
    int result=IHResumeOriginalBind(handle,name);
    @synchronized(IHResumeLock){
        NSValue *key=[NSValue valueWithPointer:handle];
        if(!result&&name&&CFGetTypeID(name)==CFStringGetTypeID()&&CFEqual(name,CFSTR("en0")))
            [IHResumeStationHandles addObject:key];
        else [IHResumeStationHandles removeObject:key];
    }
    return result;
}
static int IHWiFiResumeClose(void *handle) {
    @synchronized(IHResumeLock){[IHResumeStationHandles removeObject:[NSValue valueWithPointer:handle]];}
    return IHResumeOriginalClose(handle);
}
static int IHWiFiResumeAssociate(void *handle,CFDictionaryRef parameters,CFStringRef password) {
    BOOL station=NO;
    @synchronized(IHResumeLock){station=[IHResumeStationHandles containsObject:[NSValue valueWithPointer:handle]];}
    CFDictionaryRef snapshot=station&&parameters&&CFGetTypeID(parameters)==CFDictionaryGetTypeID()?CFDictionaryCreateCopy(NULL,parameters):NULL;
    CFStringRef secret=snapshot&&password&&CFGetTypeID(password)==CFStringGetTypeID()?(CFStringRef)CFRetain(password):NULL;
    int result=IHResumeOriginalAssociate(handle,parameters,password);
    if(!result&&snapshot&&(!password||secret)){IHWiFiResumeCache(snapshot,secret,NO);IHWiFiResumeDiagnostic();}
    if(snapshot)CFRelease(snapshot);if(secret)CFRelease(secret);
    return result;
}
static void IHWiFiResumeWarmCurrentNetwork(void) {
    // wifid重载时STA可能已经在线，不能要求用户先手动断开一次来建立缓存。
    // MobileWiFi同步查询只在独立后台队列执行，不能反向阻塞wifid的managerQueue。
    @autoreleasepool{
        void *image=dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi",RTLD_NOW);
        CFTypeRef(*create)(CFAllocatorRef,int)=image?dlsym(image,"WiFiManagerClientCreate"):NULL;
        CFArrayRef(*devices)(CFTypeRef)=image?dlsym(image,"WiFiManagerClientCopyDevices"):NULL;
        CFStringRef(*name)(CFTypeRef)=image?dlsym(image,"WiFiDeviceClientGetInterfaceName"):NULL;
        CFTypeRef(*current)(CFTypeRef)=image?dlsym(image,"WiFiDeviceClientCopyCurrentNetwork"):NULL;
        CFDictionaryRef(*record)(CFTypeRef)=image?dlsym(image,"WiFiNetworkCopyRecord"):NULL;
        CFStringRef(*password)(CFTypeRef)=image?dlsym(image,"WiFiNetworkCopyPassword"):NULL;
        if(!create||!devices||!name||!current||!record||!password)return;
        CFTypeRef manager=create(NULL,0);if(!manager)return;CFArrayRef list=devices(manager);
        if(list&&CFGetTypeID(list)==CFArrayGetTypeID())for(CFIndex i=0;i<CFArrayGetCount(list);i++){
            CFTypeRef device=CFArrayGetValueAtIndex(list,i);CFStringRef interface=name(device);
            if(!interface||!CFEqual(interface,CFSTR("en0")))continue;
            CFTypeRef network=current(device);if(!network)continue;
            CFDictionaryRef parameters=record(network);CFStringRef secret=password(network);
            if(parameters)IHWiFiResumeCache(parameters,secret,YES);
            if(parameters)CFRelease(parameters);if(secret)CFRelease(secret);CFRelease(network);break;
        }
        if(list)CFRelease(list);CFRelease(manager);IHWiFiResumeDiagnostic();
    }
}
static int IHWiFiResumeScanNetwork(void *handle,CFDictionaryRef parameters) {
    // 控制中心关闭或缓存过期后，驱动可能已没有目标BSS。扫描原上游的原生信道，不能直接依赖旧缓存。
    id channel=(__bridge id)CFDictionaryGetValue(parameters,CFSTR("CHANNEL"));
    id flags=(__bridge id)CFDictionaryGetValue(parameters,CFSTR("CHANNEL_FLAGS"));
    if(![channel isKindOfClass:NSNumber.class]||![flags isKindOfClass:NSNumber.class])return EINVAL;
    NSDictionary *options=@{@"SCAN_CHANNELS":@[@{@"CHANNEL":channel,@"CHANNEL_FLAGS":flags}],
        @"SCAN_TYPE":@1,@"SCAN_BSS_TYPE":@3,@"SCAN_NUM_SCANS":@1,@"SCAN_MAXAGE":@0,
        @"SCAN_FLAGS":@0,@"SCAN_PHY_MODE":@1,@"SCAN_MERGE":@YES,@"SCAN_INC_BSS_LIST":@YES};
    CFArrayRef results=NULL;int result=IHResumeScan(handle,&results,(__bridge CFDictionaryRef)options);
    if(results)CFRelease(results);return result;
}
static BOOL IHWiFiResumeContext(void) {
    NSDictionary *runtime=IHLiveRuntime();
    if(!runtime||!IHWiFiResumeSourceAllowed(runtime[@"sourceMode"])||![runtime[@"liveRadioRequested"] isEqual:@YES])return NO;
    BOOL ap=NO,bridge=NO;struct ifaddrs *head=NULL;if(getifaddrs(&head))return NO;
    for(struct ifaddrs *p=head;p;p=p->ifa_next){
        if((p->ifa_flags&(IFF_UP|IFF_RUNNING))!=(IFF_UP|IFF_RUNNING))continue;
        if(!strncmp(p->ifa_name,"ap",2))ap=YES;
        if(!strncmp(p->ifa_name,"bridge",6)&&p->ifa_addr&&p->ifa_addr->sa_family==AF_INET)bridge=YES;
    }
    freeifaddrs(head);return ap&&bridge;
}
static void IHWiFiResumeAttempt(unsigned generation,unsigned attempt) {
    @autoreleasepool{
        if(generation!=atomic_load(&IHResumeGeneration)||!IHWiFiResumeContext())return;
        if(IHUpstreamReady(@"en0")&&[IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue])return;
        CFDictionaryRef parameters=NULL;CFStringRef password=NULL;
        @synchronized(IHResumeLock){
            if(IHResumeParameters)parameters=(CFDictionaryRef)CFRetain(IHResumeParameters);
            if(IHResumePassword)password=(CFStringRef)CFRetain(IHResumePassword);
        }
        if(!parameters){if(password)CFRelease(password);return;}
        // 新句柄由API创建并关闭；不访问驱动对象字段，不借用系统未完成请求的句柄。
        void *handle=NULL;int result=IHResumeOpen(&handle),scanResult=0;
        if(!result&&handle){
            result=IHResumeOriginalBind(handle,CFSTR("en0"));
            if(!result&&generation==atomic_load(&IHResumeGeneration)&&IHWiFiResumeContext()){
                scanResult=IHWiFiResumeScanNetwork(handle,parameters);
                if(generation!=atomic_load(&IHResumeGeneration)||!IHWiFiResumeContext())result=ECANCELED;
                else
                result=IHResumeAssociate(handle,parameters,password);
            }
            IHResumeOriginalClose(handle);
        }
        CFRelease(parameters);if(password)CFRelease(password);
        @synchronized(IHResumeLock){IHResumeAttempts++;IHResumeLastResult=result;IHResumeLastScan=scanResult;}
        IHWiFiResumeDiagnostic();
        // 扫描等操作可以短暂占用驱动；只重试EBUSY，关闭Wi-Fi会撤销整轮重试。
        if((result==EBUSY||(scanResult&&result!=ECANCELED))&&attempt<5&&generation==atomic_load(&IHResumeGeneration))
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,350*NSEC_PER_MSEC),IHResumeQueue,^{IHWiFiResumeAttempt(generation,attempt+1);});
    }
}
static void *IHWiFiResumeSymbol(void *image,const char *name) {
    void *target=image?dlsym(image,name):NULL;Dl_info info={0};
    if(!target||!dladdr(target,&info)||!info.dli_fname)return NULL;
    return !strcmp(info.dli_fname,"/usr/sbin/wifid")||
        !strcmp(info.dli_fname,"/System/Library/PrivateFrameworks/IO80211.framework/IO80211")?target:NULL;
}
static BOOL IHInstallWiFiResume(void(*hook)(void*,void*,void**)) {
    IHResumeLock=[NSObject new];IHResumeStationHandles=[NSMutableSet new];
    const char *images[]={NULL,"/System/Library/PrivateFrameworks/IO80211.framework/IO80211"};
    void *bind=NULL,*close=NULL,*associate=NULL;
    for(unsigned i=0;i<2;i++){
        void *image=dlopen(images[i],RTLD_NOW);
        IHResumeOpen=IHWiFiResumeSymbol(image,"Apple80211Open");
        IHResumeAssociate=IHWiFiResumeSymbol(image,"Apple80211Associate");
        IHResumeScan=IHWiFiResumeSymbol(image,"Apple80211Scan");
        bind=IHWiFiResumeSymbol(image,"Apple80211BindToInterface");close=IHWiFiResumeSymbol(image,"Apple80211Close");
        associate=IHWiFiResumeSymbol(image,"Apple80211AssociateAsync");
        if(IHResumeOpen&&IHResumeAssociate&&IHResumeScan&&bind&&close&&associate)break;
    }
    if(!hook||!IHResumeOpen||!IHResumeAssociate||!IHResumeScan||!bind||!close||!associate){IHWiFiResumeDiagnostic();return NO;}
    if(notify_register_check(IHWiFiResumeTargetNotification,&IHResumeTargetToken)!=NOTIFY_STATUS_OK){IHWiFiResumeDiagnostic();return NO;}
    hook(bind,(void*)IHWiFiResumeBind,(void**)&IHResumeOriginalBind);
    hook(close,(void*)IHWiFiResumeClose,(void**)&IHResumeOriginalClose);
    hook(associate,(void*)IHWiFiResumeAssociate,(void**)&IHResumeOriginalAssociate);
    IHResumeInstalled=IHResumeOriginalBind&&IHResumeOriginalClose&&IHResumeOriginalAssociate;
    if(!IHResumeInstalled){IHWiFiResumeDiagnostic();return NO;}
    IHResumeQueue=dispatch_queue_create("com.newbie.ioshotspot.wifi-resume",DISPATCH_QUEUE_SERIAL);
    dispatch_queue_t events=dispatch_queue_create("com.newbie.ioshotspot.wifi-resume-events",DISPATCH_QUEUE_SERIAL);
    int cancel=notify_register_dispatch(IHWiFiResumeCancelNotification,&IHResumeCancelToken,events,^(int token){atomic_fetch_add(&IHResumeGeneration,1);});
    int resume=notify_register_dispatch(IHWiFiResumeNotification,&IHResumeToken,events,^(int token){
        unsigned generation=atomic_fetch_add(&IHResumeGeneration,1)+1;
        if(!IHWiFiResumeContext())return;
        @synchronized(IHResumeLock){IHResumeRequests++;}
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC),IHResumeQueue,^{IHWiFiResumeAttempt(generation,1);});
    });
    IHResumeInstalled=cancel==NOTIFY_STATUS_OK&&resume==NOTIFY_STATUS_OK;
    if(IHResumeInstalled)dispatch_after(dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),IHResumeQueue,^{IHWiFiResumeWarmCurrentNetwork();});
    IHWiFiResumeDiagnostic();return IHResumeInstalled;
}
