#pragma once
#import <Foundation/Foundation.h>
#if IH_ROOTHIDE
#include <roothide.h>
#else
#include <libroot.h>
#endif
#ifndef IH_BUILD_VERSION
#define IH_BUILD_VERSION "development"
#endif

// 项目路径均从逻辑路径转换；系统框架、系统配置及设备节点仍使用原生路径。
static inline NSString *IHJailbreakPath(NSString *path) {
#if IH_ROOTHIDE
    return jbroot(path);
#else
    return JBROOT_PATH_NSSTRING(path);
#endif
}
#define IHDataDirectory IHJailbreakPath(@"/var/lib/com.newbie.ioshotspot")
#define IHRuntimeDirectory IHJailbreakPath(@"/var/run/com.newbie.ioshotspot")
#define IHLogDirectory IHJailbreakPath(@"/var/log/com.newbie.ioshotspot")
#define IHStorePath [IHDataDirectory stringByAppendingPathComponent:@"store.json"]
#define IHNetworkJournalPath [IHDataDirectory stringByAppendingPathComponent:@"network-journal.json"]
#define IHSourceRuntimePath [IHDataDirectory stringByAppendingPathComponent:@"source-runtime.json"]
#define IHSourceHookPath [IHRuntimeDirectory stringByAppendingPathComponent:@"source-hook.json"]
#define IHUSBSourceHookPath [IHRuntimeDirectory stringByAppendingPathComponent:@"source-usb-hook.json"]
#define IHVPNMemoryHookStatePath [IHRuntimeDirectory stringByAppendingPathComponent:@"vpn-memory-hook.json"]
#define IHSharingHookStatePath [IHRuntimeDirectory stringByAppendingPathComponent:@"sharing-hooks.json"]
#define IHWiFiPrefixStatePath [IHRuntimeDirectory stringByAppendingPathComponent:@"wifi-prefix.json"]
#define IHLiveSharingStatePath [IHRuntimeDirectory stringByAppendingPathComponent:@"live-sharing.json"]
#define IHLiveRAConfigPath [IHRuntimeDirectory stringByAppendingPathComponent:@"live-rtadvd.conf"]
#define IHLiveRAPIDPath [IHRuntimeDirectory stringByAppendingPathComponent:@"live-rtadvd.pid"]
#define IHLiveForwardingLockPath [IHRuntimeDirectory stringByAppendingPathComponent:@"live-forwarding.lock"]
#define IHWiFiRankStatePath [IHRuntimeDirectory stringByAppendingPathComponent:@"wifi-rank.json"]
#define IHWiFiResumeStatePath [IHRuntimeDirectory stringByAppendingPathComponent:@"wifi-resume.json"]
#define IHSocketPath [IHRuntimeDirectory stringByAppendingPathComponent:@"control.sock"]
#define IHServiceLogPath [IHLogDirectory stringByAppendingPathComponent:@"service.log"]
