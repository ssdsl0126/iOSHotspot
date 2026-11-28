#import "../common/IHVPNMemoryPolicy.h"
#import "../common/IHVPNMemoryProcess.h"
#import "../common/IHVPNMemoryEvents.h"
#import "../common/IHPaths.h"
#include <mach/mach.h>
#include <sys/sysctl.h>
#include <dlfcn.h>
#include <errno.h>
#include <notify.h>
#include <stdatomic.h>

extern int proc_name(int, void *, uint32_t);
typedef int (*IHMemoryControlFunction)(uint32_t, int32_t, uint32_t, void *, size_t);
static IHMemoryControlFunction IHOriginalMemoryControl;
static _Thread_local BOOL IHInsideMemoryControl;
static NSCache *IHVPNBundleCache;
static int32_t IHMemoryTargetMB;
static BOOL IHUsePriorityEvents;
static int IHMemoryReadyToken = -1, IHMemoryCounterToken = -1;
static _Atomic(uint64_t) IHMemoryEventCount;

static void IHMemoryEvent(void) {
    uint64_t count = atomic_fetch_add_explicit(&IHMemoryEventCount, 1, memory_order_relaxed) + 1;
    if (IHMemoryCounterToken >= 0) notify_set_state(IHMemoryCounterToken, count);
    // 管理进程仅发布通知；诊断文件由现有 root 后台按事件写入。
    notify_post(IHVPNMemoryEventName);
}

static int IHApplyPriorityEvent(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t size) {
    int incomingError = errno;
    IHInsideMemoryControl = YES;
    NSDictionary *identity = nil;
    @autoreleasepool { @try { identity = IHVPNProcessIdentity(pid, IHVPNBundleCache); } @catch (__unused NSException *exception) {} }
    errno = incomingError;
    int result = IHOriginalMemoryControl(command, pid, flags, buffer, size);
    int savedError = errno;
    // iOS 15 通过优先级事件管理进程，事件完成后立即提高同一 VPN 的限额。
    if (identity && result == 0 && IHVPNProcessMatches(identity)) {
        IHVPNMemoryLimits limits = {0};
        if (!IHOriginalMemoryControl(8, pid, 0, &limits, sizeof(limits))) {
            if (!IHVPNMemoryRaiseLimits(&limits, IHMemoryTargetMB) ||
                !IHOriginalMemoryControl(7, pid, 0, &limits, sizeof(limits))) IHMemoryEvent();
        }
    }
    IHInsideMemoryControl = NO;
    errno = savedError;
    return result;
}

static int IHMemoryControl(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t size) {
    if (!IHInsideMemoryControl && pid > 1 && command == 2 && IHUsePriorityEvents) return IHApplyPriorityEvent(command, pid, flags, buffer, size);
    if (IHInsideMemoryControl || pid <= 1 || (command != 5 && command != 6 && command != 7))
        return IHOriginalMemoryControl(command, pid, flags, buffer, size);
    // 未核实的参数形态原样放行，保留系统接口的错误处理语义。
    if ((command == 7 && (!buffer || size != sizeof(IHVPNMemoryLimits))) ||
        ((command == 5 || command == 6) && ((int32_t)flags <= 0 || buffer || size)))
        return IHOriginalMemoryControl(command, pid, flags, buffer, size);
    int incomingError = errno;
    IHInsideMemoryControl = YES;
    NSDictionary *identity = nil;
    IHVPNMemoryLimits original = {0}, updated = {0};
    BOOL adjusted = NO;
    @autoreleasepool { @try {
        identity = IHVPNProcessIdentity(pid, IHVPNBundleCache);
        if (identity) {
            if (command == 7) {
                vm_size_t readSize = 0;
                if (vm_read_overwrite(mach_task_self(), (vm_address_t)buffer, sizeof(original), (vm_address_t)&original, &readSize) != KERN_SUCCESS || readSize != sizeof(original)) identity = nil;
            } else original.activeMB = original.inactiveMB = (int32_t)flags;
            if (identity) { updated = original; adjusted = IHVPNMemoryRaiseLimits(&updated, IHMemoryTargetMB); }
        }
    } @catch (__unused NSException *exception) { identity = nil; adjusted = NO; } }
    if (adjusted && !IHVPNProcessMatches(identity)) { identity = nil; adjusted = NO; }
    // 只替换本次调用的局部副本，不改调用方缓冲区、优先级或 fatal 属性。
    errno = incomingError;
    int result = IHOriginalMemoryControl(command, pid, adjusted && command != 7 ? (uint32_t)updated.activeMB : flags,
                                         adjusted && command == 7 ? &updated : buffer, size);
    int savedError = errno;
    if (identity && result == 0) IHMemoryEvent();
    IHInsideMemoryControl = NO;
    errno = savedError;
    return result;
}

static void IHInitializeExistingVPNProcesses(void) {
    // 加载时只处理一次已有 VPN，后续由系统限额写入同步触发。
    int capacity = proc_listallpids(NULL, 0) + 128;
    pid_t *pids = capacity > 128 && capacity < 65536 ? calloc((size_t)capacity, sizeof(pid_t)) : NULL;
    int count = pids ? proc_listallpids(pids, capacity * (int)sizeof(pid_t)) : 0;
    for (int index = 0; index < count && index < capacity; ++index) { @autoreleasepool { @try {
        NSDictionary *identity = IHVPNProcessIdentity(pids[index], IHVPNBundleCache);
        if (!identity) continue;
        IHVPNMemoryLimits updated = {0};
        if (IHOriginalMemoryControl(8, pids[index], 0, &updated, sizeof(updated))) continue;
        if (IHVPNMemoryRaiseLimits(&updated, IHMemoryTargetMB) && IHVPNProcessMatches(identity) &&
            !IHOriginalMemoryControl(7, pids[index], 0, &updated, sizeof(updated))) IHMemoryEvent();
    } @catch (__unused NSException *exception) {} } }
    free(pids);
    notify_post(IHVPNMemoryEventName);
}

__attribute__((constructor)) static void IHInstallVPNMemoryHook(void) { @autoreleasepool {
    char name[64] = {0};
    if (getuid() != 0 || proc_name(getpid(), name, sizeof(name)) <= 0 || strcmp(name, "runningboardd")) return;
    uint64_t physicalMemoryBytes = 0; size_t length = sizeof(physicalMemoryBytes);
    sysctlbyname("hw.memsize", &physicalMemoryBytes, &length, NULL, 0);
    IHMemoryTargetMB = IHVPNMemoryLimitMB(physicalMemoryBytes);
    IHUsePriorityEvents = NSProcessInfo.processInfo.operatingSystemVersion.majorVersion < 16;
    IHVPNBundleCache = [NSCache new]; IHVPNBundleCache.countLimit = 128;
    notify_register_check(IHVPNMemoryEventName, &IHMemoryReadyToken);
    notify_register_check(IHVPNMemoryCounterName, &IHMemoryCounterToken);
    void (*hook)(void *, void *, void **) = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (!hook) {
        // 部分 iOS 15 注入器不导出全局兼容接口，沿用项目的 libroot 路径解析。
        void *library = dlopen(IHJailbreakPath(@"/usr/lib/libsubstrate.dylib").fileSystemRepresentation, RTLD_NOW);
        if (library) hook = dlsym(library, "MSHookFunction");
    }
    void *symbol = dlsym(RTLD_DEFAULT, "memorystatus_control");
    if (hook && symbol) hook(symbol, (void *)&IHMemoryControl, (void **)&IHOriginalMemoryControl);
    if (IHMemoryReadyToken >= 0) notify_set_state(IHMemoryReadyToken, IHVPNMemoryEventState(getpid(), IHMemoryTargetMB, IHOriginalMemoryControl != NULL));
    notify_post(IHVPNMemoryEventName);
    if (IHOriginalMemoryControl) dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ @autoreleasepool { IHInitializeExistingVPNProcesses(); } });
} }
