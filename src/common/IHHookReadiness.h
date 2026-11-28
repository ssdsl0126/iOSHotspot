#pragma once
#import "IHSharingRuntime.h"

// 每项独立采集并保留原因，完整检查后再汇总，避免第一个失败遮住其他服务的问题。
static NSDictionary *IHStartupHookCheck(NSString *identifier, NSString *module, NSString *service, const char *process, NSString *path, NSArray<NSArray<NSString *> *> *requirements) {
    NSDictionary *readFailure = nil;
    NSDictionary *state = IHNativeReadJSONChecked(path, &readFailure);
    NSMutableArray<NSString *> *errors = [NSMutableArray new];
    if (!state) {
        if ([readFailure[@"check"] isEqual:@"open"]) {
            int code = [readFailure[@"errno"] intValue];
            [errors addObject:[NSString stringWithFormat:@"无法读取模块状态：%s（errno=%d）", strerror(code), code]];
        } else if ([readFailure[@"check"] isEqual:@"metadata"]) {
            [errors addObject:@"模块状态文件的类型、所有者、权限或大小不符合要求"];
        } else [errors addObject:@"模块状态缺失或格式无效"];
    } else {
        if (![state[@"packageVersion"] isEqual:@(IH_BUILD_VERSION)])
            [errors addObject:[NSString stringWithFormat:@"模块版本不匹配（需要 %s，实际 %@）", IH_BUILD_VERSION, state[@"packageVersion"] ?: @"未知"]];
        if (!IHNativeProcess([state[@"pid"] intValue], process)) [errors addObject:@"模块记录未对应当前存活的服务进程"];
        for (NSArray<NSString *> *requirement in requirements)
            if (![state[requirement[0]] isEqual:@YES]) [errors addObject:requirement[1]];
        if (errors.count) {
            for (NSString *key in @[@"apiResult", @"error"])
                if ([state[key] isKindOfClass:NSString.class] && [state[key] length] && ![state[key] isEqual:@"ready"]) [errors addObject:state[key]];
            if ([state[@"missingSymbols"] isKindOfClass:NSArray.class] && [state[@"missingSymbols"] count])
                [errors addObject:[NSString stringWithFormat:@"缺失接口：%@", [state[@"missingSymbols"] componentsJoinedByString:@", "]]];
        }
    }
    return @{@"id":identifier, @"module":module, @"service":service, @"process":@(process), @"ready":@(errors.count == 0),
             @"pid":state[@"pid"] ?: @0, @"error":[errors componentsJoinedByString:@"；"]};
}

static NSDictionary *IHStartupHookReadiness(NSDictionary *memory) {
    NSMutableArray<NSDictionary *> *checks = [NSMutableArray new];
    [checks addObject:IHStartupHookCheck(@"wifiSource", @"Wi-Fi 来源 Hook", @"com.apple.wifid", "wifid", IHSourceHookPath,
                                        @[@[@"hookInstalled", @"来源接口 Hook 未安装成功"]])];
    [checks addObject:IHStartupHookCheck(@"usbSource", @"USB 来源 Hook", @"com.apple.UserEventAgent-System", "UserEventAgent", IHUSBSourceHookPath,
                                        @[@[@"hookInstalled", @"来源接口 Hook 未安装成功"]])];
    [checks addObject:IHStartupHookCheck(@"sharing", @"热点共享 Hook", @"com.apple.MobileInternetSharing", "misd", IHSharingHookStatePath,
                                        @[@[@"ready", @"共享 Hook 未安装成功"], @[@"familyGuardReady", @"转发保护未就绪"],
                                          @[@"wifiPrefixReady", @"Wi-Fi 前缀模块未就绪"], @[@"liveSwitchReady", @"连续共享模块未就绪"]])];
    [checks addObject:IHStartupHookCheck(@"wifiRank", @"Wi-Fi 排序 Hook", @"com.apple.wifid", "wifid", IHWiFiRankStatePath,
                                        @[@[@"installed", @"排序 Hook 未安装成功"]])];
    [checks addObject:IHStartupHookCheck(@"wifiAutoJoin", @"Wi-Fi 自动加入 Hook", @"com.apple.wifid", "wifid",
                                        [IHRuntimeDirectory stringByAppendingPathComponent:@"wifi-autojoin.json"],
                                        @[@[@"installed", @"自动加入 Hook 未安装成功"], @[@"interactionReady", @"Wi-Fi 交互状态接口未就绪"]])];
    BOOL memoryReady = [memory[@"installed"] boolValue] && [memory[@"supported"] boolValue];
    NSString *memoryError = [memory[@"error"] isKindOfClass:NSString.class] ? memory[@"error"] : nil;
    [checks addObject:@{@"id":@"vpnMemory", @"module":@"VPN 内存 Hook", @"service":@"com.apple.runningboardd", @"process":@"runningboardd",
                        @"pid":memory[@"pid"] ?: @0, @"ready":@(memoryReady), @"error":memoryReady ? @"" : (memoryError.length ? memoryError : @"VPN 内存 Hook 未就绪")}];
    NSMutableArray<NSString *> *failures = [NSMutableArray new];
    for (NSDictionary *check in checks) if (![check[@"ready"] boolValue])
        [failures addObject:[NSString stringWithFormat:@"%@ / %@（%@）：%@", check[@"service"], check[@"process"], check[@"module"], check[@"error"]]];
    NSString *error = failures.count ? [NSString stringWithFormat:@"以下模块校验失败：\n%@\n\n请开启上述服务的插件注入，不要在注入管理工具中屏蔽它们，然后重启用户空间后重试。", [failures componentsJoinedByString:@"\n"]] : @"";
    return @{@"ready":@(failures.count == 0), @"checks":checks, @"error":error};
}

static void IHLogStartupHookReadiness(NSDictionary *readiness, NSString *command) {
    // launchd 将后台标准错误写入项目 service.log；通过项和失败项都记录，便于完整排查。
    for (NSDictionary *check in readiness[@"checks"])
        NSLog(@"iOSHotspot Hook 校验[%@] %@ / %@（%@，pid=%@）：%@%@", command, check[@"service"], check[@"process"], check[@"module"], check[@"pid"],
              [check[@"ready"] boolValue] ? @"通过" : @"失败：", check[@"error"]);
    if (![readiness[@"ready"] boolValue]) NSLog(@"iOSHotspot %@", readiness[@"error"]);
}
