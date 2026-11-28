#pragma once
#import <Foundation/Foundation.h>

static inline BOOL IHWiFiDataPlanAuthorized(NSDictionary *runtime,BOOL wifiReady,BOOL identityReady) {
    if(!wifiReady||![runtime[@"version"] isEqual:@1]||![runtime[@"enabled"] isEqual:@YES])return NO;
    if([runtime[@"liveSwitch"] isEqual:@1]){
        return identityReady&&[runtime[@"liveRadioRequested"] isEqual:@YES]&&
            [@[@"wifi",@"vpn"] containsObject:runtime[@"source"]?:@""];
    }
    return [runtime[@"source"] isEqual:@"wifi"]&&[runtime[@"upstream"] isEqual:@"en0"];
}
