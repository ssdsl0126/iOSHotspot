#pragma once
#import "../common/IHPaths.h"
#import "../common/IHWiFiResume.h"
#import <objc/runtime.h>
#import <objc/message.h>

static void (*IHCCOriginalMISPrompt)(id,SEL);
static void (*IHCCOriginalWiFiAction)(id,SEL,NSInteger);
static void (*IHSettingsOriginalJoin)(id,SEL,id);
static int IHCCWiFiAvailableToken=-1,IHCCWiFiTargetToken=-1;
static char IHSettingsScanPauseKey;

static BOOL IHCCWiFiArgument(Class cls,NSString *name,unsigned index,const char *types) {
    Method method=class_getInstanceMethod(cls,NSSelectorFromString(name));
    char *type=method?method_copyArgumentType(method,index):NULL;
    BOOL valid=type&&strchr(types,type[0]);free(type);return valid;
}
static BOOL IHCCWiFiResumeAllowed(void) {
    uint64_t until=0;double now=IHMonotonicTime();
    // SpringBoard不能连接项目的Unix socket。只读系统通知中的短期状态，实际授权仍由wifid检查。
    return IHCCWiFiAvailableToken>=0&&notify_get_state(IHCCWiFiAvailableToken,&until)==NOTIFY_STATUS_OK&&
        until>now&&until<=now+25;
}
static void IHCCResumeClient(id client) {
    ((void(*)(id,SEL,BOOL))objc_msgSend)(client,NSSelectorFromString(@"setUserAutoJoinState:"),YES);
    notify_post(IHWiFiResumeNotification);
}
static void IHCCWiFiAction(id monitor,SEL selector,NSInteger action) {
    if(action==0)notify_post(IHWiFiResumeCancelNotification);
    IHCCOriginalWiFiAction(monitor,selector,action);
}
static void IHCCWiFiMISPrompt(id monitor,SEL selector) {
    if(!IHCCWiFiResumeAllowed()){IHCCOriginalMISPrompt(monitor,selector);return;}
    id client=((id(*)(id,SEL))objc_msgSend)(monitor,NSSelectorFromString(@"client"));
    if(!client){IHCCOriginalMISPrompt(monitor,selector);return;}
    IHCCResumeClient(client);
    ((void(*)(id,SEL))objc_msgSend)(monitor,NSSelectorFromString(@"_updateState"));
}
static void IHSettingsJoin(id controller,SEL selector,id record) {
    uint64_t target=0;
    BOOL matching=IHCCWiFiResumeAllowed()&&[record isKindOfClass:NSClassFromString(@"WFNetworkScanRecord")]&&
        notify_get_state(IHCCWiFiTargetToken,&target)==NOTIFY_STATUS_OK&&target&&
        IHWiFiResumeFingerprint(((id(*)(id,SEL))objc_msgSend)(record,NSSelectorFromString(@"ssid")))==target;
    if(matching){
        id client=((id(*)(id,SEL))objc_msgSend)(controller,NSSelectorFromString(@"wifiClient"));
        if(client){
            // 设置页的周期扫描会占用关联所需的驱动资源，先按原生入口暂停，再有界恢复。
            id ticket=[NSObject new];
            objc_setAssociatedObject(controller,&IHSettingsScanPauseKey,ticket,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            ((void(*)(id,SEL))objc_msgSend)(controller,NSSelectorFromString(@"_pauseScanning"));
            IHCCResumeClient(client);
            __weak id weakController=controller;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,6*NSEC_PER_SEC),dispatch_get_main_queue(),^{
                id current=weakController;
                if(!current||objc_getAssociatedObject(current,&IHSettingsScanPauseKey)!=ticket)return;
                objc_setAssociatedObject(current,&IHSettingsScanPauseKey,nil,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                ((void(*)(id,SEL))objc_msgSend)(current,NSSelectorFromString(@"_resumeScanning"));
            });
            return;
        }
    }
    // 仅恢复原上游；选择其他网络、企业认证和非插件热点继续使用系统流程。
    if(objc_getAssociatedObject(controller,&IHSettingsScanPauseKey)){
        objc_setAssociatedObject(controller,&IHSettingsScanPauseKey,nil,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        ((void(*)(id,SEL))objc_msgSend)(controller,NSSelectorFromString(@"_resumeScanning"));
    }
    IHSettingsOriginalJoin(controller,selector,record);
}
static BOOL IHInstallControlCenterWiFi(void) {
    dlopen("/System/Library/PrivateFrameworks/WiFiKit.framework/WiFiKit",RTLD_NOW);
    Class monitor=NSClassFromString(@"WFControlCenterStateMonitor"),client=NSClassFromString(@"WFClient");
    BOOL settings=[NSProcessInfo.processInfo.processName isEqual:@"Preferences"];
    Class list=NSClassFromString(@"WFNetworkListController"),record=NSClassFromString(@"WFNetworkScanRecord");
    if(!IHWiFiNamedMethod(client,@"setUserAutoJoinState:",3,"v")||
       !IHCCWiFiArgument(client,@"setUserAutoJoinState:",2,"Bc"))return NO;
    if(settings){
        if(!IHWiFiNamedMethod(list,@"_associateToScanRecord:",3,"v")||
           !IHCCWiFiArgument(list,@"_associateToScanRecord:",2,"@")||
           !IHWiFiNamedMethod(list,@"_pauseScanning",2,"v")||!IHWiFiNamedMethod(list,@"_resumeScanning",2,"v")||
           !IHWiFiNamedMethod(list,@"wifiClient",2,"@")||!IHWiFiNamedMethod(record,@"ssid",2,"@"))return NO;
    }else if(!IHWiFiNamedMethod(monitor,@"_promptMISDisable",2,"v")||
       !IHWiFiNamedMethod(monitor,@"_performAction:",3,"v")||!IHCCWiFiArgument(monitor,@"_performAction:",2,"qQ")||
       !IHWiFiNamedMethod(monitor,@"client",2,"@")||!IHWiFiNamedMethod(monitor,@"_updateState",2,"v"))return NO;
    if(notify_register_check(IHWiFiResumeAvailableNotification,&IHCCWiFiAvailableToken)!=NOTIFY_STATUS_OK||
       notify_register_check(IHWiFiResumeTargetNotification,&IHCCWiFiTargetToken)!=NOTIFY_STATUS_OK)return NO;
    void(*hook)(Class,SEL,IMP,IMP*)=dlsym(RTLD_DEFAULT,"MSHookMessageEx");
    if(!hook){void *image=dlopen(IHJailbreakPath(@"/usr/lib/libsubstrate.dylib").fileSystemRepresentation,RTLD_NOW);if(image)hook=dlsym(image,"MSHookMessageEx");}
    if(!hook)return NO;
    if(settings){
        hook(list,NSSelectorFromString(@"_associateToScanRecord:"),(IMP)IHSettingsJoin,(IMP*)&IHSettingsOriginalJoin);
        return IHSettingsOriginalJoin!=NULL;
    }
    hook(monitor,NSSelectorFromString(@"_performAction:"),(IMP)IHCCWiFiAction,(IMP*)&IHCCOriginalWiFiAction);
    hook(monitor,NSSelectorFromString(@"_promptMISDisable"),(IMP)IHCCWiFiMISPrompt,(IMP*)&IHCCOriginalMISPrompt);
    return IHCCOriginalWiFiAction&&IHCCOriginalMISPrompt;
}
