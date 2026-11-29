#pragma once
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#include <stdint.h>
#include <string.h>

#define IHWiFiResumeNotification "com.newbie.ioshotspot.resume-wifi"
#define IHWiFiResumeCancelNotification "com.newbie.ioshotspot.cancel-wifi-resume"
#define IHWiFiResumeAvailableNotification "com.newbie.ioshotspot.wifi-resume-available"
#define IHWiFiResumeCacheNotification "com.newbie.ioshotspot.wifi-resume-cache-changed"
#define IHWiFiResumeTargetNotification "com.newbie.ioshotspot.wifi-resume-target"
static inline BOOL IHWiFiResumeSourceAllowed(NSString *source) {
    return [source isEqual:@"auto"] || [source isEqual:@"vpn"];
}
static inline BOOL IHWiFiResumeContextAllowed(NSDictionary *runtime,BOOL bridgeReady) {
    return runtime&&[runtime[@"enabled"] isEqual:@YES]&&IHWiFiResumeSourceAllowed(runtime[@"sourceMode"])&&
        [runtime[@"liveRadioRequested"] isEqual:@YES]&&bridgeReady;
}
// 通知只发布原网络的不可逆标识，不传递SSID、密码或驱动参数。
static inline uint64_t IHWiFiResumeFingerprint(id name) {
    NSData *data=[name isKindOfClass:NSData.class]?name:
        [name isKindOfClass:NSString.class]?[name dataUsingEncoding:NSUTF8StringEncoding]:nil;
    if(!data.length||data.length>32)return 0;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];CC_SHA256(data.bytes,(CC_LONG)data.length,digest);
    uint64_t result=0;memcpy(&result,digest,sizeof(result));return result?:1;
}
