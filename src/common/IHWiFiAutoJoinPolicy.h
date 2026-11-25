#pragma once
#import <Foundation/Foundation.h>

// 只为插件管理的Wi-Fi上游恢复原生已选信道；固定蜂窝来源保持原生策略。
static inline BOOL IHWiFiAutoJoinScanChannelAllowed(NSUInteger channel,BOOL nativeIs2GHz){
    return nativeIs2GHz&&channel>=1&&channel<=13;
}
static inline BOOL IHWiFiAutoJoinContextAllowed(NSDictionary *runtime,BOOL authorized,BOOL accessPoint,
                                              BOOL bridge,BOOL associated,BOOL carPlay,BOOL callActive){
    if(![runtime[@"version"] isEqual:@1]||![runtime[@"enabled"] isEqual:@YES]||!authorized||
       !accessPoint||!bridge||associated||carPlay||callActive)return NO;
    NSString *mode=runtime[@"sourceMode"]?:runtime[@"source"];
    return [@[@"auto",@"wifi",@"vpn"] containsObject:mode?:@""];
}
static inline BOOL IHWiFiAutoJoinAllowed(NSDictionary *runtime,BOOL authorized,BOOL accessPoint,
                                       BOOL bridge,BOOL associated,BOOL carPlay,BOOL callActive,NSUInteger channel){
    return channel>=1&&channel<=13&&IHWiFiAutoJoinContextAllowed(runtime,authorized,accessPoint,bridge,associated,carPlay,callActive);
}
