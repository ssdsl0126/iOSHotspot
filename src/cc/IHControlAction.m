#import "IHControlAction.h"
#import "../common/IHProtocol.h"
#import "../common/IHSourceMode.h"

NSDictionary *IHSetHotspotFromControlCenter(BOOL selected, NSError **error) {
    if (!selected) return IHRequest(@{@"command": @"stop"}, error);

    NSDictionary *status = IHRequest(@{@"command": @"status"}, error);
    if (![status[@"ok"] boolValue]) return status;
    if (![status[@"enabled"] isKindOfClass:NSNumber.class]) {
        return @{@"ok": @NO, @"error": @"无法确认 iOSHotspot 启用状态，未开启热点。"};
    }
    if (![status[@"enabled"] boolValue]) {
        // 走完整启用流程，保留当前来源、IPv6及自动关闭规则。
        NSDictionary *response = IHRequest(@{@"command": @"enable"}, error);
        if (![response[@"ok"] boolValue]) return response;
        if (![response[@"enabled"] isKindOfClass:NSNumber.class] || ![response[@"enabled"] boolValue]) {
            return @{@"ok": @NO, @"error": @"iOSHotspot 尚未启用，未开启热点。"};
        }
    }
    return IHRequest(@{@"command": @"start"}, error);
}

NSDictionary *IHSetSourceFromControlCenter(NSString *source, NSError **error) {
    if (!IHSourceModeSupported(source)) return @{@"ok": @NO, @"error": @"不支持的共享模式。"};
    NSDictionary *status = IHRequest(@{@"command": @"status"}, error);
    if (![status[@"ok"] boolValue]) return status;
    if (![status[@"hotspotOn"] isKindOfClass:NSNumber.class] || !IHSourceModeSupported(status[@"source"])) {
        return @{@"ok": @NO, @"error": @"无法确认热点状态与共享模式，未切换模式。"};
    }
    if ([status[@"source"] isEqual:source]) return status;
    if ([status[@"hotspotOn"] boolValue]) return @{@"ok": @NO, @"error": @"请先关闭热点再切换模式。"};
    // 后台再次检查真实共享状态，拦住查询后热点被其他入口开启的竞争情况。
    NSDictionary *response = IHRequest(@{@"command": @"configure", @"config": @{@"source": source}}, error);
    if ([response[@"ok"] boolValue] && ![response[@"source"] isEqual:source]) {
        return @{@"ok": @NO, @"error": @"后台尚未确认新的共享模式，请稍后重试。"};
    }
    return response;
}
