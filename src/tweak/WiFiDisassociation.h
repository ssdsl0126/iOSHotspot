#pragma once

// iOS15 在启动 SoftAP 前主动断开 STA；只保护已授权热点的短暂启动窗口。
static int (*IHOriginalWiFiDisassociateExt)(void *,CFDictionaryRef);
static NSObject *IHWiFiDisassociationLock;
static NSString *IHWiFiDisassociationSession;
static double IHWiFiDisassociationStarted;
static unsigned IHWiFiDisassociationSkipped;

static BOOL IHWiFiDisassociationStartup(NSString **session){
    BOOL present=NO;NSString *failure=nil;NSDictionary *runtime=IHReadRuntime(&present,&failure);
    if(!runtime||![runtime[@"enabled"] isEqual:@YES])return NO;
    BOOL live=[runtime[@"liveSwitch"] isEqual:@1];
    if(!IHWiFiRankSourceAuthorized(runtime,@"en0",live&&IHLiveRuntime()!=nil))return NO;
    if(live&&![runtime[@"liveRadioRequested"] isEqual:@YES])return NO;
    NSDictionary *sharing=IHKernelVPNStore(@"com.apple.MobileInternetSharing");
    if(![sharing[@"UState"] isEqual:@1023]||IHSharingIsReady(sharing)||
       !IHUpstreamReady(@"en0")||![IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue])return NO;
    if(live)*session=runtime[@"liveNonce"];
    else{
        // 旧 Wi-Fi 模式每次启动均原子发布授权，用本轮文件身份区分独立启动。
        struct stat metadata={0};if(lstat(IHRuntimePath,&metadata))return NO;
        *session=[NSString stringWithFormat:@"%llu:%lld:%ld",(unsigned long long)metadata.st_ino,
            (long long)metadata.st_mtimespec.tv_sec,metadata.st_mtimespec.tv_nsec];
    }
    return [*session isKindOfClass:NSString.class]&&[*session length]>0;
}
static int IHWiFiDisassociateExt(void *handle,CFDictionaryRef parameters){
    @autoreleasepool{
        int reason=0;BOOL candidate=NO;
        if(parameters&&CFGetTypeID(parameters)==CFDictionaryGetTypeID()){
            CFTypeRef value=CFDictionaryGetValue(parameters,CFSTR("DISASSOC_REASON"));
            candidate=value&&CFGetTypeID(value)==CFNumberGetTypeID()&&
                CFNumberGetValue(value,kCFNumberIntType,&reason)&&reason==7;
        }
        if(candidate){
            NSString *session=nil;
            if(IHWiFiDisassociationStartup(&session)){
                @synchronized(IHWiFiDisassociationLock){
                    double now=NSProcessInfo.processInfo.systemUptime;
                    if(![IHWiFiDisassociationSession isEqual:session]){
                        IHWiFiDisassociationSession=[session copy];IHWiFiDisassociationStarted=now;IHWiFiDisassociationSkipped=0;
                    }
                    // 原因7也用于其他断线场景，不能在热点运行全程拦截。
                    if(now-IHWiFiDisassociationStarted<5&&IHWiFiDisassociationSkipped<8){
                        IHWiFiDisassociationSkipped++;
                        atomic_store(&IHWiFiRankPreservedStartup,true);
                        return 0;
                    }
                }
            }
        }
        return IHOriginalWiFiDisassociateExt(handle,parameters);
    }
}
static BOOL IHInstallWiFiDisassociation(void (*hook)(void*,void*,void**)){
    // 其他系统仅有同名符号证据，未验证本次原因映射，继续保持既有行为。
    if(NSProcessInfo.processInfo.operatingSystemVersion.majorVersion!=15)return NO;
    // iOS15 的实际调用进入 wifid 自带实现；框架还有同名入口，不能混用。
    void *image=dlopen(NULL,RTLD_NOW);
    void *target=image?dlsym(image,"Apple80211DisassociateExt"):NULL;
    Dl_info info={0};
    if(!hook||!target||!dladdr(target,&info)||!info.dli_fname||strcmp(info.dli_fname,"/usr/sbin/wifid"))return NO;
    IHWiFiDisassociationLock=[NSObject new];
    hook(target,(void*)IHWiFiDisassociateExt,(void**)&IHOriginalWiFiDisassociateExt);
    return IHOriginalWiFiDisassociateExt!=NULL;
}
