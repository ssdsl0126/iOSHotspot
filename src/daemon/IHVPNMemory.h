#pragma once
#import <Foundation/Foundation.h>
#include <TargetConditionals.h>
#import "../common/IHSharingRuntime.h"
#include "../common/IHVPNMemoryPolicy.h"
#include "../common/IHVPNMemoryEvents.h"
#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR
#import "../common/IHVPNMemoryProcess.h"
#include <notify.h>
extern int memorystatus_control(uint32_t, int32_t, uint32_t, void *, size_t);
static dispatch_queue_t IHMemoryDiagnosticQueue;
static NSCache *IHMemoryDiagnosticCache;
static NSArray *IHMemoryKnownProcesses;
static int IHMemoryEventToken = -1, IHMemoryCountToken = -1;
static uint64_t IHMemoryRefreshCount;

static NSDictionary *IHVPNMemoryCollect(BOOL discover) {
    uint64_t state = 0, events = 0;
    BOOL stateRead = IHMemoryEventToken >= 0 && notify_get_state(IHMemoryEventToken, &state) == NOTIFY_STATUS_OK;
    if (IHMemoryCountToken >= 0) notify_get_state(IHMemoryCountToken, &events);
    pid_t hostPID = (pid_t)(state >> 32);
    BOOL versionMatches = ((state >> 12) & 0xfffffu) == IHVPNMemoryBuildToken();
    BOOL hostAlive = IHNativeProcess(hostPID, "runningboardd");
    BOOL ready = stateRead && IHVPNMemoryEventMatches(state) && hostAlive;
    NSString *error = @"";
    if (!stateRead) error = @"无法读取 runningboardd 的模块就绪通知。";
    else if (!state) error = @"未收到 runningboardd 的模块就绪通知，请确认该服务允许插件注入。";
    else if (!versionMatches) error = @"runningboardd 中加载的 VPN 内存模块版本不匹配。";
    else if (!hostAlive) error = @"模块就绪通知对应的 runningboardd 进程已失效。";
    else if (!(state & 1)) error = @"runningboardd 的 memorystatus_control Hook 未安装成功。";
    if (discover) {
        NSMutableArray *found = [NSMutableArray new];
        int capacity = proc_listallpids(NULL, 0) + 128;
        pid_t *pids = capacity > 128 && capacity < 65536 ? calloc((size_t)capacity, sizeof(pid_t)) : NULL;
        int count = pids ? proc_listallpids(pids, capacity * (int)sizeof(pid_t)) : 0;
        for (int index = 0; index < count && index < capacity; ++index) {
            NSDictionary *identity = IHVPNProcessIdentity(pids[index], IHMemoryDiagnosticCache);
            if (identity) [found addObject:identity];
        }
        free(pids); IHMemoryKnownProcesses = found; IHMemoryRefreshCount++;
    }
    NSMutableArray *live = [NSMutableArray new];
    for (NSDictionary *entry in IHMemoryKnownProcesses) {
        if (!IHVPNProcessMatches(entry)) continue;
        pid_t pid = [entry[@"pid"] intValue];
        IHVPNMemoryLimits limits = {0}; struct rusage_info_v0 usage = {0};
        // 后台只读取内核限额，扩容完全由管理进程内的同步 Hook 完成。
        if (memorystatus_control(8, pid, 0, &limits, sizeof(limits)) || proc_pid_rusage(pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage)) continue;
        NSMutableDictionary *current = [entry mutableCopy]; current[@"footprintBytes"] = @(usage.ri_phys_footprint);
        current[@"activeMB"] = @(limits.activeMB); current[@"inactiveMB"] = @(limits.inactiveMB);
        current[@"activeAttr"] = @(limits.activeAttributes); current[@"inactiveAttr"] = @(limits.inactiveAttributes);
        [live addObject:current];
    }
    uint64_t physical = 0; size_t length = sizeof(physical); sysctlbyname("hw.memsize", &physical, &length, NULL, 0);
    return @{@"enabled":@YES, @"supported":@(ready), @"installed":@(ready), @"pid":@(hostPID), @"packageVersion":@(IH_BUILD_VERSION),
             @"backend":@"runningboard-event-hook", @"trigger":NSProcessInfo.processInfo.operatingSystemVersion.majorVersion < 16 ? @"jetsam-priority-event" : @"memory-limit-write", @"periodicPolling":@NO, @"physicalMemoryBytes":@(physical),
             @"capacityGB":@(IHVPNMemoryCapacityGB(physical)), @"targetMB":@(IHVPNMemoryLimitMB(physical)),
             @"vpnLimitEvents":@(events), @"eventRefreshes":@(IHMemoryRefreshCount), @"processes":live,
             @"error":error};
}
#endif

static inline void IHVPNMemoryStart(void) {
#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR
    IHMemoryDiagnosticCache = [NSCache new]; IHMemoryDiagnosticCache.countLimit = 128;
    IHMemoryDiagnosticQueue = dispatch_queue_create("com.newbie.ioshotspot.vpn-memory-diagnostics", DISPATCH_QUEUE_SERIAL);
    notify_register_check(IHVPNMemoryCounterName, &IHMemoryCountToken);
    notify_register_dispatch(IHVPNMemoryEventName, &IHMemoryEventToken, IHMemoryDiagnosticQueue, ^(int token) { @autoreleasepool {
        IHNativeWriteRuntimeJSON(IHVPNMemoryHookStatePath, IHVPNMemoryCollect(YES));
    }});
    dispatch_sync(IHMemoryDiagnosticQueue, ^{ IHNativeWriteRuntimeJSON(IHVPNMemoryHookStatePath, IHVPNMemoryCollect(YES)); });
#endif
}
static NSDictionary *IHVPNMemorySnapshot(void) {
#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR
    __block NSDictionary *value;
    dispatch_sync(IHMemoryDiagnosticQueue, ^{ value = IHVPNMemoryCollect(NO); });
    return value;
#else
    return @{@"enabled":@YES, @"supported":@NO, @"periodicPolling":@NO, @"backend":@"runningboard-event-hook"};
#endif
}
