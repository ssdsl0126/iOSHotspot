#import <Foundation/Foundation.h>
#import "../src/cc/IHControlAction.h"

// 使用实际控制中心动作实现，替换IPC以核对启停顺序及失败边界。
static NSMutableArray *commands;
static NSMutableArray *requests;
static NSArray *responses;
static NSUInteger responseIndex;
static BOOL transportFailure;
NSDictionary *IHRequest(NSDictionary *request, NSError **error) {
    [commands addObject:request[@"command"]];
    [requests addObject:request];
    if (transportFailure) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:61 userInfo:nil];
        return nil;
    }
    if (responseIndex >= responses.count) abort();
    return responses[responseIndex++];
}
static int checks;
static NSDictionary *Run(BOOL selected, NSArray *states, NSArray *expected) {
    commands = [NSMutableArray new]; requests = [NSMutableArray new]; responses = states; responseIndex = 0;
    NSDictionary *result = IHSetHotspotFromControlCenter(selected, NULL);
    checks++;
    if (![commands isEqual:expected]) { NSLog(@"命令顺序错误：%@", commands); exit(1); }
    return result;
}
static void Check(BOOL value, NSString *message) {
    checks++;
    if (!value) { NSLog(@"FAIL %@", message); exit(1); }
    printf("PASS %s\n", message.UTF8String);
}
static NSDictionary *RunSource(NSString *source, NSArray *states, NSArray *expected) {
    commands = [NSMutableArray new]; requests = [NSMutableArray new];
    responses = states; responseIndex = 0;
    NSDictionary *result = IHSetSourceFromControlCenter(source, NULL);
    Check([requests isEqual:expected], @"模式切换只提交来源配置，不启停热点或更改其他选项");
    Check(responseIndex == responses.count, @"读取预期的后台回执");
    return result;
}
int main(void) { @autoreleasepool {
    NSDictionary *disabled = @{@"ok": @YES, @"enabled": @NO};
    NSDictionary *enabled = @{@"ok": @YES, @"enabled": @YES};
    NSDictionary *started = @{@"ok": @YES, @"enabled": @YES, @"hotspotOn": @YES};
    NSDictionary *stopped = @{@"ok": @YES, @"enabled": @YES, @"hotspotOn": @NO};
    NSDictionary *failure = @{@"ok": @NO, @"error": @"VPN尚未就绪"};
    Check(Run(YES, @[disabled, enabled, started], @[@"status", @"enable", @"start"]) == started, @"停用状态先启用再开启热点");
    Check(Run(YES, @[enabled, started], @[@"status", @"start"]) == started, @"已启用时直接开启热点，不重新绑定来源");
    Check(Run(NO, @[stopped], @[@"stop"]) == stopped, @"关闭只发stop，保留插件启用状态");
    Check(Run(NO, @[disabled], @[@"stop"]) == disabled, @"停用状态收到关闭命令也不启用插件");
    Check(Run(YES, @[disabled, failure], @[@"status", @"enable"]) == failure, @"启用失败立即返回真实错误，不发送start");
    Check(Run(YES, @[disabled, enabled, failure], @[@"status", @"enable", @"start"]) == failure, @"开启失败不重复切换，不关闭插件或改写来源");
    Check(Run(YES, @[failure], @[@"status"]) == failure, @"状态查询失败时不修改热点");
    Check(![Run(YES, @[@{@"ok": @YES}], @[@"status"])[@"ok"] boolValue], @"状态缺少启用读数时不误判为已启用");
    Check(![Run(YES, @[disabled, disabled], @[@"status", @"enable"])[@"ok"] boolValue], @"启用回读仍停用时不发送start");
    transportFailure = YES; commands = [NSMutableArray new]; NSError *error = nil;
    Check(!IHSetHotspotFromControlCenter(YES, &error) && error.code == 61 && [commands isEqual:@[@"status"]], @"IPC断连保留错误且不继续修改");
    transportFailure = NO;
    NSDictionary *query = @{@"command": @"status"};
    NSDictionary *off = @{@"ok": @YES, @"hotspotOn": @NO, @"source": @"auto"};
    NSDictionary *on = @{@"ok": @YES, @"hotspotOn": @YES, @"source": @"auto"};
    for (NSString *source in @[@"auto", @"cellular", @"wifi", @"vpn"]) {
        NSDictionary *before = [source isEqual:@"auto"] ? @{@"ok": @YES, @"hotspotOn": @NO, @"source": @"wifi"} : off;
        NSDictionary *after = @{@"ok": @YES, @"hotspotOn": @NO, @"source": source};
        NSDictionary *configure = @{@"command": @"configure", @"config": @{@"source": source}};
        Check(RunSource(source, @[before, after], @[query, configure]) == after, @"热点关闭时可切换现有四种模式");
        if (![source isEqual:@"auto"]) Check(![RunSource(source, @[on], @[query])[@"ok"] boolValue], @"热点开启时拒绝切换其他模式");
    }
    Check(RunSource(@"auto", @[off], @[query]) == off, @"重复选择当前模式不写配置");
    Check(RunSource(@"auto", @[on], @[query]) == on, @"热点开启时重复选择当前模式也不写配置");
    Check(![RunSource(@"wifi-vpn", @[], @[])[@"ok"] boolValue], @"拒绝四种模式之外的值");
    Check(RunSource(@"wifi", @[failure], @[query]) == failure, @"后台状态查询失败时保留真实错误");
    Check(![RunSource(@"wifi", @[@{@"ok": @YES, @"source": @"auto"}], @[query])[@"ok"] boolValue], @"热点读数缺失时拒绝切换");
    Check(![RunSource(@"wifi", @[@{@"ok": @YES, @"hotspotOn": @NO}], @[query])[@"ok"] boolValue], @"当前模式未知时拒绝切换");
    NSDictionary *configure = @{@"command": @"configure", @"config": @{@"source": @"wifi"}};
    Check(RunSource(@"wifi", @[off, failure], @[query, configure]) == failure, @"查询后热点被开启或后台拒绝时保留错误且不重试");
    Check(![RunSource(@"wifi", @[off, off], @[query, configure])[@"ok"] boolValue], @"回执未确认目标模式时不报告成功");
    transportFailure = YES; requests = [NSMutableArray new]; commands = [NSMutableArray new]; error = nil;
    Check(!IHSetSourceFromControlCenter(@"wifi", &error) && error.code == 61 && [requests isEqual:@[query]], @"切换时IPC断连不写配置");
    printf("%d control center checks passed\n", checks);
    return 0;
} }
