#import "IHActivator.h"
#import "../common/IHPaths.h"
#include <dlfcn.h>
#include <objc/message.h>
#include <unistd.h>

// Selector 和调用签名对照官方 headers 分支的 LAActivator.h：
// https://github.com/rpetrich/libactivator/blob/headers/LAActivator.h
// sharedInstance、isRunningInsideSpringBoard、registerListener:forName:。
// LAListener.h 明确要求在 SpringBoard 中注册；不能把 selector 存在当成跨进程可用证据。

@interface IHActivator ()
@property(nonatomic, copy) NSDictionary *details;
@property(nonatomic) void *library;
@end

@implementation IHActivator
- (instancetype)init {
    self = [super init];
    if (self) [self refreshAvailability];
    return self;
}
- (BOOL)available { return NO; }
- (NSDictionary *)diagnostics { return self.details ?: @{}; }
- (void)refreshAvailability {
    NSString *path = IHJailbreakPath(@"/usr/lib/libactivator.dylib");
    NSMutableDictionary *details = [@{
        @"available": @NO,
        @"requestedListenerNames": @[@"com.ssdsl.ioshotspot.start", @"com.ssdsl.ioshotspot.stop", @"com.ssdsl.ioshotspot.toggle"],
        @"registeredListenerNames": @[],
        @"libraryPath": path,
        @"libraryPresent": @(access(path.fileSystemRepresentation, F_OK) == 0),
        @"officialRegistrationHost": @"SpringBoard",
        @"springBoardInjectionPermitted": @NO,
        @"registrationAttempted": @NO,
        @"runtimeAcceptedEvents": @0,
        @"acceptance": @"未验收：指定手机没有 Activator；未注册或执行动作。"
    } mutableCopy];
    if (![details[@"libraryPresent"] boolValue]) {
        details[@"reasonCode"] = @"dependency-missing";
        details[@"reason"] = @"未安装 rootless Activator。官方自定义动作注册仅支持 SpringBoard，本项目不在 SpringBoard 加载常驻动作代码。";
        self.details = details;
        return;
    }
    if (!self.library) self.library = dlopen(path.fileSystemRepresentation, RTLD_LAZY | RTLD_LOCAL);
    if (!self.library) {
        details[@"reasonCode"] = @"library-load-failed";
        const char *message = dlerror();
        details[@"reason"] = message ? [NSString stringWithUTF8String:message] : @"Activator 动态库加载失败。";
        self.details = details;
        return;
    }
    // 动态库可能注册常驻 Objective-C 类，不主动 dlclose，避免类实现指向已卸载映像。
    Class activatorClass = NSClassFromString(@"LAActivator");
    SEL sharedSelector = sel_registerName("sharedInstance");
    SEL hostSelector = sel_registerName("isRunningInsideSpringBoard");
    SEL registerSelector = sel_registerName("registerListener:forName:");
    if (!activatorClass || ![activatorClass respondsToSelector:sharedSelector]) {
        details[@"reasonCode"] = @"api-unavailable";
        details[@"reason"] = @"Activator 官方共享实例接口不可用。";
        self.details = details;
        return;
    }
    @try {
        id instance = ((id (*)(id, SEL))objc_msgSend)(activatorClass, sharedSelector);
        BOOL canReadHost = instance && [instance respondsToSelector:hostSelector];
        BOOL exposesRegistration = instance && [instance respondsToSelector:registerSelector];
        BOOL insideSpringBoard = canReadHost && ((BOOL (*)(id, SEL))objc_msgSend)(instance, hostSelector);
        details[@"hostQueryAvailable"] = @(canReadHost);
        details[@"registrationSelectorPresent"] = @(exposesRegistration);
        details[@"runningInsideSpringBoard"] = @(insideSpringBoard);
        details[@"reasonCode"] = @"official-host-unsupported";
        details[@"reason"] = @"官方 registerListener:forName: 仅在 SpringBoard 可用。后台服务与主屏幕应用不具备受支持的跨进程注册路径；本项目不注入 SpringBoard，故未注册任何动作。";
    } @catch (NSException *exception) {
        details[@"reasonCode"] = @"api-query-failed";
        details[@"reason"] = [NSString stringWithFormat:@"Activator 宿主能力检查失败：%@", exception.reason ?: exception.name];
    }
    self.details = details;
}
@end
