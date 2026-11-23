#import "IHHotspotCompatibility.h"
#include <dlfcn.h>

@implementation IHHotspotCompatibility {
    NSThread *_thread;
    dispatch_semaphore_t _ready;
    CFTypeRef _manager;
    CFTypeRef (*_create)(CFAllocatorRef, int);
    void (*_schedule)(CFTypeRef, CFRunLoopRef, CFStringRef);
    CFTypeRef (*_copyProperty)(CFTypeRef, CFStringRef);
    void (*_setProperty)(CFTypeRef, CFStringRef, CFTypeRef);
    int (*_discoveryState)(CFTypeRef);
    void (*_setDiscovery)(CFTypeRef, CFDictionaryRef);
    void (*_unschedule)(CFTypeRef, CFRunLoopRef, CFStringRef);
}
+ (instancetype)shared {
    static IHHotspotCompatibility *instance;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ instance = [IHHotspotCompatibility new]; });
    return instance;
}
- (instancetype)init {
    if ((self = [super init])) {
        void *library = dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi", RTLD_NOW);
        if (!library) return self;
        _create = dlsym(library, "WiFiManagerClientCreate");
        _schedule = dlsym(library, "WiFiManagerClientScheduleWithRunLoop");
        _copyProperty = dlsym(library, "WiFiManagerClientCopyProperty");
        _setProperty = dlsym(library, "WiFiManagerClientSetProperty");
        _discoveryState = dlsym(library, "WiFiManagerClientGetMISDiscoveryState");
        _setDiscovery = dlsym(library, "WiFiManagerClientSetMISDiscoveryStateExt");
        _unschedule = dlsym(library, "WiFiManagerClientUnscheduleFromRunLoop");
        if (_create && _schedule && _unschedule && _copyProperty && _setProperty && _discoveryState && _setDiscovery) {
            _ready = dispatch_semaphore_create(0);
            _thread = [[NSThread alloc] initWithTarget:self selector:@selector(runManagerThread) object:nil];
            _thread.name = @"com.newbie.ioshotspot.compatibility";
            [_thread start];
            dispatch_semaphore_wait(_ready, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
        }
    }
    return self;
}
- (void)runManagerThread {
    @autoreleasepool {
        _manager = _create(NULL, 0);
        if (_manager) _schedule(_manager, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        NSPort *port = [NSMachPort port];
        [NSRunLoop.currentRunLoop addPort:port forMode:NSDefaultRunLoopMode];
        dispatch_semaphore_signal(_ready);
        [NSRunLoop.currentRunLoop run];
        if (_manager) {
            _unschedule(_manager, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
            CFRelease(_manager);
            _manager = NULL;
        }
    }
}
- (void)executeBlock:(dispatch_block_t)block {
    @autoreleasepool {
        if (block) block();
    }
}
- (void)performOnManagerThread:(dispatch_block_t)block {
    if (NSThread.currentThread == _thread) {
        block();
    } else {
        [self performSelector:@selector(executeBlock:) onThread:_thread withObject:[block copy] waitUntilDone:YES];
    }
}
- (NSDictionary *)readStateOnManagerThread {
    if (!_manager) return @{@"available": @NO, @"error": @"无法连接系统的热点设置服务。"};
    id value = CFBridgingRelease(_copyProperty(_manager, CFSTR("phBandPreference")));
    // 已核对系统bandPreference：未保存该属性时，intValue向nil取值为0，表示默认关闭。
    if (!value) return @{@"available": @YES, @"enabled": @NO, @"usesSystemDefault": @YES};
    if (![value isKindOfClass:NSNumber.class] || ([value integerValue] != 0 && [value integerValue] != 1)) {
        return @{@"available": @NO, @"error": @"无法读取系统的最大兼容性状态。"};
    }
    return @{@"available": @YES, @"enabled": @([value boolValue])};
}
- (NSDictionary *)state {
    @synchronized (self) {
        if (!_thread || !_manager) return @{@"available": @NO, @"error": @"无法连接系统的热点设置服务。"};
        __block NSDictionary *result = nil;
        [self performOnManagerThread:^{
            result = [self readStateOnManagerThread];
        }];
        return result ?: @{@"available": @NO, @"error": @"无法读取系统的最大兼容性状态。"};
    }
}
- (void)applyDiscovery:(int)discovery enabled:(BOOL)enabled {
    // Frida核实的原生选项组合；保留当前发现状态，不强开热点，不直接强制信道。
    NSMutableDictionary *options = [@{@"SOFTAP_ENABLE": @(discovery != 0), @"SOFTAP_IMMEDIATE_DISABLE": @YES} mutableCopy];
    if (enabled) options[@"SOFTAP_FORCE_2_4G_CHANNEL"] = @YES;
    _setDiscovery(_manager, (__bridge CFDictionaryRef)options);
}
- (NSDictionary *)setEnabled:(BOOL)enabled error:(NSError **)error {
    @synchronized (self) {
        if (!_thread || !_manager) {
            if (error) *error = [NSError errorWithDomain:@"iOSHotspot.Compatibility" code:1 userInfo:@{NSLocalizedDescriptionKey: @"无法连接系统的热点设置服务。"}];
            return nil;
        }
        __block NSDictionary *result = nil;
        __block NSError *callError = nil;
        [self performOnManagerThread:^{
            NSDictionary *before = [self readStateOnManagerThread];
            if (![before[@"available"] boolValue]) {
                callError = [NSError errorWithDomain:@"iOSHotspot.Compatibility" code:1 userInfo:@{NSLocalizedDescriptionKey: before[@"error"]}];
                return;
            }
            BOOL previous = [before[@"enabled"] boolValue];
            if (previous == enabled) {
                result = before;
                return;
            }
            int discovery = self->_discoveryState(self->_manager);
            // 系统setter保存unsigned int；不要用CFBoolean替代原生数值类型。
            self->_setProperty(self->_manager, CFSTR("phBandPreference"), (__bridge CFTypeRef)@(enabled ? 1u : 0u));
            NSDictionary *actual = [self readStateOnManagerThread];
            if ([actual[@"available"] boolValue] && [actual[@"enabled"] boolValue] == enabled) {
                [self applyDiscovery:discovery enabled:enabled];
                result = actual;
                return;
            }
            self->_setProperty(self->_manager, CFSTR("phBandPreference"), (__bridge CFTypeRef)@(previous ? 1u : 0u));
            callError = [NSError errorWithDomain:@"iOSHotspot.Compatibility" code:2 userInfo:@{NSLocalizedDescriptionKey: @"系统没有确认兼容性设置，已恢复原选项。"}];
        }];
        if (!result && error) *error = callError;
        return result;
    }
}
@end
