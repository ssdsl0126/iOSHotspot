#pragma once
#import <Foundation/Foundation.h>

enum { IHWiFiRankDefault = 0, IHWiFiRankNever = 3 };

static inline BOOL IHWiFiRankSourceAuthorized(NSDictionary *runtime,NSString *interface,BOOL vpnAuthorized){
    if(![interface isEqual:@"en0"]||![runtime[@"version"] isEqual:@1]||![runtime[@"enabled"] isEqual:@YES])return NO;
    if([runtime[@"source"] isEqual:@"wifi"])return [runtime[@"upstream"] isEqual:@"en0"];
    if([runtime[@"source"] isEqual:@"vpn"])return vpnAuthorized;
    // 自动模式暂时落到蜂窝时，也要跟踪Wi-Fi重新取得地址后的排序。
    return [runtime[@"source"] isEqual:@"cellular"]&&[runtime[@"sourceMode"] isEqual:@"auto"]&&
        [runtime[@"liveSwitch"] isEqual:@1]&&vpnAuthorized;
}

// 只有真实Wi-Fi地址和链路就绪后才恢复联网资格，掉线期间仍使用系统Never排序。
static inline BOOL IHWiFiRankShouldPreserve(NSDictionary *runtime,NSString *interface,NSInteger rank,BOOL wifiReady,BOOL accessPointActive,BOOL vpnAuthorized) {
    return rank==IHWiFiRankNever&&wifiReady&&accessPointActive&&IHWiFiRankSourceAuthorized(runtime,interface,vpnAuthorized);
}
