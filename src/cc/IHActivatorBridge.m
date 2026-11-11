#import "IHActivatorBridge.h"
#import "../common/IHProtocol.h"
#import <libactivator/LAListener.h>
#include <objc/message.h>
#include <dlfcn.h>
#include <unistd.h>

// 所有 Activator selector 及参数由官方 headers 分支核对；不静态链接 libactivator。
// https://github.com/rpetrich/libactivator/blob/headers/LAActivator.h
// https://github.com/rpetrich/libactivator/blob/headers/LAListener.h
// https://github.com/rpetrich/libactivator/blob/headers/LAEvent.h

@class IHActivatorActionListener;
@interface IHActivatorBridge ()
@property(nonatomic, strong) dispatch_queue_t requestQueue;
@property(nonatomic, strong) NSMutableDictionary *details;
@property(nonatomic, strong) NSHashTable *abortedEvents;
@property(nonatomic, strong) NSArray<IHActivatorActionListener *> *listeners;
@property(nonatomic, strong) id activator;
@property(nonatomic) void *library;
@property(nonatomic) BOOL registered;
@property(nonatomic) BOOL registering;
@property(nonatomic, strong) id pendingEvent;
@property(nonatomic, copy) NSString *pendingName;
@property(nonatomic) NSUInteger actionSerial;
@property(nonatomic) BOOL inFlight;
- (void)receiveEvent:(id)event listenerName:(NSString *)name;
- (void)abortEvent:(id)event listenerName:(NSString *)name;
@end

@interface IHActivatorActionListener : NSObject <LAListener>
@property(nonatomic, weak) IHActivatorBridge *bridge;
@property(nonatomic, copy) NSString *listenerName;
@end

@implementation IHActivatorActionListener
- (void)activator:(LAActivator *)activator receiveEvent:(LAEvent *)event forListenerName:(NSString *)listenerName {
    if ([listenerName isEqualToString:self.listenerName]) [self.bridge receiveEvent:event listenerName:listenerName];
}
- (void)activator:(LAActivator *)activator receiveEvent:(LAEvent *)event {
    [self.bridge receiveEvent:event listenerName:self.listenerName];
}
- (void)activator:(LAActivator *)activator abortEvent:(LAEvent *)event forListenerName:(NSString *)listenerName {
    if ([listenerName isEqualToString:self.listenerName]) [self.bridge abortEvent:event listenerName:listenerName];
}
- (void)activator:(LAActivator *)activator abortEvent:(LAEvent *)event {
    [self.bridge abortEvent:event listenerName:self.listenerName];
}
- (NSString *)activator:(LAActivator *)activator requiresLocalizedTitleForListenerName:(NSString *)listenerName {
    if ([listenerName hasSuffix:@".start"]) return @"iOSHotspot：开启热点";
    if ([listenerName hasSuffix:@".stop"]) return @"iOSHotspot：关闭热点";
    return @"iOSHotspot：切换热点";
}
- (NSString *)activator:(LAActivator *)activator requiresLocalizedDescriptionForListenerName:(NSString *)listenerName {
    return @"由 iOSHotspot 后台服务执行；停用、来源保护或规则阻止时不执行。";
}
- (NSString *)activator:(LAActivator *)activator requiresLocalizedGroupForListenerName:(NSString *)listenerName { return @"iOSHotspot"; }
- (NSNumber *)activator:(LAActivator *)activator requiresRequiresAssignmentForListenerName:(NSString *)listenerName { return @YES; }
- (NSArray *)activator:(LAActivator *)activator requiresCompatibleEventModesForListenerWithName:(NSString *)listenerName {
    // 仅承诺解锁后的 SpringBoard/应用事件，不在锁屏中绕过设备保护。
    return @[@"springboard", @"application"];
}
- (BOOL)activator:(LAActivator *)activator requiresNeedsPoweredDisplayForListenerName:(NSString *)listenerName { return NO; }
@end

@implementation IHActivatorBridge
+ (instancetype)sharedBridge {
    static IHActivatorBridge *bridge;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ bridge = [IHActivatorBridge new]; });
    return bridge;
}
- (instancetype)init {
    self = [super init];
    if (self) {
        _abortedEvents = [NSHashTable hashTableWithOptions:NSPointerFunctionsWeakMemory | NSPointerFunctionsObjectPointerPersonality];
        _requestQueue = dispatch_queue_create("com.ssdsl.ioshotspot.activator.ipc", DISPATCH_QUEUE_SERIAL);
        _details = [@{
            @"available": @NO, @"registrationAttempted": @NO, @"registrationReadbackVerified": @NO,
            @"registeredListenerNames": @[], @"runtimeDeliveryVerified": @NO, @"successfulActionCount": @0,
            @"scope": @"仅 iOS 15–17 可选 CCSupport 模块已加载的 SpringBoard 宿主",
            @"acceptance": @"未验收：测试手机没有 Activator。"
        } mutableCopy];
    }
    return self;
}
- (void)updateDiagnostics:(NSDictionary *)updates {
    @synchronized (self) { [_details addEntriesFromDictionary:updates]; }
}
- (NSDictionary *)diagnostics { @synchronized (self) { return [_details copy]; } }
- (BOOL)available { @synchronized (self) { return _registered; } }
- (void)unavailable:(NSString *)code message:(NSString *)message {
    @synchronized (self) {
        _registered = NO;
        [_details addEntriesFromDictionary:@{@"available": @NO, @"reasonCode": code, @"reason": message}];
    }
}
- (void)registerIfSupported {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ [self registerIfSupported]; });
        return;
    }
    if (self.registered || self.registering || self.listeners.count) return;
    NSInteger major = NSProcessInfo.processInfo.operatingSystemVersion.majorVersion;
    if (major < 15 || major >= 18) { [self unavailable:@"unsupported-os" message:@"Activator 桥接仅在 iOS 15–17 可选 CCSupport 模块中提供。"]; return; }
    if (![NSBundle.mainBundle.bundleIdentifier isEqualToString:@"com.apple.springboard"]) {
        [self unavailable:@"unsupported-host" message:@"官方监听器必须在 SpringBoard 注册；未在其他进程尝试注册。"]; return;
    }
    self.registering = YES;
    NSString *path = nil;
    for (NSString *candidate in @[IHJailbreakPath(@"/usr/lib/libactivator.dylib")]) {
        if (access(candidate.fileSystemRepresentation, F_OK) == 0) { path = candidate; break; }
    }
    if (!path) {
        self.registering = NO;
        [self unavailable:@"dependency-missing" message:@"没有找到 Activator 动态库，未注册动作。"];
        return;
    }
    if (!self.library) self.library = dlopen(path.fileSystemRepresentation, RTLD_LAZY | RTLD_LOCAL);
    if (!self.library) {
        const char *message = dlerror(); self.registering = NO;
        [self unavailable:@"library-load-failed" message:message ? [NSString stringWithUTF8String:message] : @"Activator 动态库加载失败。"];
        return;
    }
    // Objective-C 类与协议由动态库注册，进程存活期间不 dlclose。
    Class activatorClass = NSClassFromString(@"LAActivator");
    SEL shared = sel_registerName("sharedInstance"), host = sel_registerName("isRunningInsideSpringBoard");
    SEL registerListener = sel_registerName("registerListener:forName:"), listenerForName = sel_registerName("listenerForName:");
    SEL hasListener = sel_registerName("hasListenerWithName:"), unregisterListener = sel_registerName("unregisterListenerWithName:");
    if (!activatorClass || ![activatorClass respondsToSelector:shared]) {
        self.registering = NO; [self unavailable:@"api-unavailable" message:@"Activator 官方共享实例接口不可用。"]; return;
    }
    NSMutableArray<IHActivatorActionListener *> *attempted = [NSMutableArray new];
    @try {
        id activator = ((id (*)(id, SEL))objc_msgSend)(activatorClass, shared);
        NSArray *selectors = @[@"isRunningInsideSpringBoard", @"registerListener:forName:", @"listenerForName:", @"hasListenerWithName:", @"unregisterListenerWithName:"];
        for (NSString *selector in selectors) {
            if (!activator || ![activator respondsToSelector:NSSelectorFromString(selector)]) @throw [NSException exceptionWithName:@"UnsupportedActivatorAPI" reason:@"Activator 官方注册或回读接口不完整。" userInfo:nil];
        }
        if (!((BOOL (*)(id, SEL))objc_msgSend)(activator, host)) @throw [NSException exceptionWithName:@"UnsupportedActivatorHost" reason:@"Activator 未确认当前在 SpringBoard 宿主中。" userInfo:nil];
        [self updateDiagnostics:@{@"libraryPath": path, @"correctHost": @YES, @"registrationAttempted": @YES}];
        self.activator = activator;
        for (NSString *command in @[@"start", @"stop", @"toggle"]) {
            NSString *name = [@"com.ssdsl.ioshotspot." stringByAppendingString:command];
            id existing = ((id (*)(id, SEL, id))objc_msgSend)(activator, listenerForName, name);
            if (existing) @throw [NSException exceptionWithName:@"ActivatorNameConflict" reason:[NSString stringWithFormat:@"监听器名称 %@ 已有其他实例，未覆盖。", name] userInfo:nil];
            IHActivatorActionListener *listener = [IHActivatorActionListener new]; listener.bridge = self; listener.listenerName = name;
            // 先保留实例，防止 void 注册调用发生部分成功或随后抛异常。
            [attempted addObject:listener];
            ((void (*)(id, SEL, id, id))objc_msgSend)(activator, registerListener, listener, name);
            id readback = ((id (*)(id, SEL, id))objc_msgSend)(activator, listenerForName, name);
            BOOL present = ((BOOL (*)(id, SEL, id))objc_msgSend)(activator, hasListener, name);
            if (!present || readback != listener) @throw [NSException exceptionWithName:@"ActivatorRegistrationUnverified" reason:[NSString stringWithFormat:@"%@ 注册后没有回读到同一监听器实例。", name] userInfo:nil];
        }
        self.listeners = attempted;
        @synchronized (self) { _registered = YES; }
        [self updateDiagnostics:@{@"available": @YES, @"registrationReadbackVerified": @YES, @"registeredListenerNames": [attempted valueForKey:@"listenerName"], @"reasonCode": @"registered-awaiting-runtime-acceptance", @"reason": @"三个动作已在正确宿主注册并回读；实际事件投递和热点行为仍需真机验收。"}];
    } @catch (NSException *exception) {
        // 仅撤销已回读属于本项目实例的注册，保留其他插件的同名监听器。
        for (IHActivatorActionListener *listener in attempted) {
            @try {
                id current = ((id (*)(id, SEL, id))objc_msgSend)(self.activator, listenerForName, listener.listenerName);
                if (current == listener) ((void (*)(id, SEL, id))objc_msgSend)(self.activator, unregisterListener, listener.listenerName);
            } @catch (NSException *ignored) { }
        }
        // 若第三方注销失败仍保留实例至宿主退出，避免残留注册引用已释放对象。
        self.listeners = attempted;
        [self updateDiagnostics:@{@"registeredListenerNames": @[], @"registrationReadbackVerified": @NO}];
        [self unavailable:@"registration-failed" message:exception.reason ?: exception.name];
    }
    self.registering = NO;
}
- (NSString *)commandForName:(NSString *)name {
    NSDictionary *commands = @{@"com.ssdsl.ioshotspot.start": @"start", @"com.ssdsl.ioshotspot.stop": @"stop", @"com.ssdsl.ioshotspot.toggle": @"toggle"};
    return commands[name];
}
- (void)finishEvent:(id)event serial:(NSUInteger)serial success:(BOOL)success message:(NSString *)message {
    if (!self.inFlight || self.pendingEvent != event || serial != self.actionSerial) return;
    @synchronized (self) { if ([self.abortedEvents containsObject:event]) { success = NO; message = @"Activator 事件已撤销。"; } }
    self.inFlight = NO; self.pendingEvent = nil; self.pendingName = nil;
    [self updateDiagnostics:@{@"lastActionSucceeded": @(success), @"lastActionError": success ? @"" : (message ?: @"动作未完成"), @"lastActionAt": @(NSDate.date.timeIntervalSince1970)}];
    if (!success) return;
    // 官方 LAEvent 只声明 NSCoding，不声明 NSCopying；异步块强引用原事件，不复制。
    dispatch_async(dispatch_get_main_queue(), ^{
        @synchronized (self) {
            if ([self.abortedEvents containsObject:event]) { [self updateDiagnostics:@{@"lastActionSucceeded": @NO, @"lastActionError": @"Activator 事件在确认后撤销，未标记 handled。"}]; return; }
        }
        @try {
            SEL handled = sel_registerName("setHandled:");
            if (![event respondsToSelector:handled]) return;
            ((void (*)(id, SEL, BOOL))objc_msgSend)(event, handled, YES);
            NSDictionary *current = self.diagnostics;
            [self updateDiagnostics:@{@"runtimeDeliveryVerified": @YES, @"successfulActionCount": @([current[@"successfulActionCount"] unsignedIntegerValue] + 1)}];
        } @catch (NSException *exception) {
            [self updateDiagnostics:@{@"lastActionSucceeded": @NO, @"lastActionError": exception.reason ?: @"无法确认 Activator 事件处理结果。"}];
        }
    });
}
- (void)confirmEvent:(id)event serial:(NSUInteger)serial desired:(BOOL)desired remaining:(NSUInteger)remaining deadline:(NSDate *)deadline {
    if (!self.inFlight || self.pendingEvent != event || serial != self.actionSerial) return;
    NSError *error = nil;
    NSDictionary *status = IHRequest(@{@"command": @"status"}, &error);
    if (![status[@"ok"] boolValue] || ![status[@"enabled"] boolValue]) {
        [self finishEvent:event serial:serial success:NO message:error.localizedDescription ?: ([status[@"enabled"] boolValue] ? @"无法读取热点状态。" : @"iOSHotspot 已停用，事件未标记成功。")];
        return;
    }
    if ([status[@"hotspotOn"] isKindOfClass:NSNumber.class] && [status[@"hotspotOn"] boolValue] == desired) {
        [self finishEvent:event serial:serial success:YES message:nil]; return;
    }
    if (remaining == 0 || deadline.timeIntervalSinceNow <= 0) {
        [self finishEvent:event serial:serial success:NO message:@"命令已请求，但系统热点状态未在期限内确认；没有重试切换。"];
        return;
    }
    // 仅事件执行窗口短暂只读复查；不存在热点关闭时常驻轮询。
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC), self.requestQueue, ^{
        [self confirmEvent:event serial:serial desired:desired remaining:remaining - 1 deadline:deadline];
    });
}
- (void)receiveEvent:(id)event listenerName:(NSString *)name {
    if (!event || ![self commandForName:name]) return;
    dispatch_async(self.requestQueue, ^{
        if (!self.available || self.inFlight) return;
        @synchronized (self) { if ([self.abortedEvents containsObject:event]) return; }
        @try {
            SEL isHandled = sel_registerName("isHandled");
            if (![event respondsToSelector:sel_registerName("setHandled:")] || ([event respondsToSelector:isHandled] && ((BOOL (*)(id, SEL))objc_msgSend)(event, isHandled))) return;
        } @catch (NSException *exception) { return; }
        self.inFlight = YES; self.pendingEvent = event; self.pendingName = name;
        NSUInteger serial = ++self.actionSerial;
        NSError *error = nil;
        NSDictionary *before = IHRequest(@{@"command": @"status"}, &error);
        if (![before[@"ok"] boolValue] || ![before[@"enabled"] boolValue] || ![before[@"hotspotOn"] isKindOfClass:NSNumber.class]) {
            [self finishEvent:event serial:serial success:NO message:![before[@"enabled"] boolValue] ? @"iOSHotspot 未启用，未执行 Activator 动作。" : (error.localizedDescription ?: @"无法读取真实热点状态。")];
            return;
        }
        @synchronized (self) {
            if ([self.abortedEvents containsObject:event]) { [self finishEvent:event serial:serial success:NO message:@"Activator 事件已撤销，未发送热点命令。"]; return; }
        }
        NSString *command = [self commandForName:name];
        BOOL desired = [command isEqualToString:@"toggle"] ? ![before[@"hotspotOn"] boolValue] : [command isEqualToString:@"start"];
        // toggle 只解析一次目标，之后只发一次明确 start/stop，不翻转重试。
        NSDictionary *response = IHRequest(@{@"command": desired ? @"start" : @"stop"}, &error);
        if (![response[@"ok"] boolValue]) {
            NSString *message = [response[@"error"] isKindOfClass:NSString.class] ? response[@"error"] : error.localizedDescription;
            [self finishEvent:event serial:serial success:NO message:message ?: @"后台服务拒绝动作。"];
            return;
        }
        [self confirmEvent:event serial:serial desired:desired remaining:8 deadline:[NSDate dateWithTimeIntervalSinceNow:6]];
    });
}
- (void)abortEvent:(id)event listenerName:(NSString *)name {
    if (!event || ![self commandForName:name]) return;
    @synchronized (self) { [self.abortedEvents addObject:event]; }
    dispatch_async(self.requestQueue, ^{
        if (self.inFlight && self.pendingEvent == event && [self.pendingName isEqualToString:name]) {
            ++self.actionSerial; self.inFlight = NO; self.pendingEvent = nil; self.pendingName = nil;
            [self updateDiagnostics:@{@"lastActionSucceeded": @NO, @"lastActionError": @"Activator 事件被撤销；未标记 handled，也没有反向切换重试。"}];
        }
    });
}
@end
