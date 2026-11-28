#import <UIKit/UIKit.h>
#import <ControlCenterUIKit/CCUIMenuModuleViewController.h>
#import <notify.h>
#import "../common/IHProtocol.h"
#import "../common/IHSourceMode.h"
#import "IHControlAction.h"

@class IHControlModule;
@interface IHControlMenuController : CCUIMenuModuleViewController
@property(nonatomic, weak) IHControlModule *module;
@property(nonatomic, copy) NSString *displayedSource;
- (void)updateMenu;
@end

// 此 bundle 由 CCSupport 按需加载，不注入额外的 SpringBoard tweak。
@interface IHControlModule : NSObject<CCUIContentModule>
@property(nonatomic) BOOL actualSelected;
@property(nonatomic) BOOL reading;
@property(nonatomic) BOOL refreshPending;
@property(nonatomic) BOOL changing;
@property(nonatomic) int notificationToken;
@property(nonatomic, strong) dispatch_queue_t requestQueue;
@property(nonatomic, strong) IHControlMenuController *menuController;
@property(nonatomic, copy) NSDictionary *actualStatus;
@property(nonatomic, copy) NSString *actionError;
- (BOOL)isSelected;
- (void)setSelected:(BOOL)selected;
- (void)reloadActualState;
- (void)selectSource:(NSString *)source;
@end

static NSString *IHControlSourceTitle(NSString *source) {
    return @{@"auto": @"自动", @"cellular": @"蜂窝数据", @"wifi": @"Wi-Fi", @"vpn": @"VPN"}[source ?: @""] ?: @"未知模式";
}

@implementation IHControlMenuController
- (void)viewDidLoad {
    [super viewDidLoad];
    // 系统在加载视图时会初始化菜单容器，必须重新提交实际模式。
    self.displayedSource = nil;
    [self updateMenu];
}
- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.module reloadActualState];
}
- (void)willTransitionToExpandedContentMode:(BOOL)expanded {
    [super willTransitionToExpandedContentMode:expanded];
    if (expanded) {
        [self setUseIndentedLayout:YES];
        self.displayedSource = nil;
        [self updateMenu];
        [self.module reloadActualState];
    }
}
- (void)buttonTapped:(id)sender forEvent:(UIEvent *)event {
    [self.module setSelected:!self.module.isSelected];
}
- (BOOL)shouldBeginTransitionToExpandedContentModule {
    // iOS 15 在收起后清空原生菜单，必须在系统检查是否允许再次展开前补回。
    [self updateMenu];
    return [super shouldBeginTransitionToExpandedContentModule];
}
- (void)updateMenu {
    IHControlModule *module = self.module;
    if (!module) return;
    NSString *source = module.actualStatus[@"source"];
    BOOL known = module.actualStatus != nil;
    self.selected = module.isSelected;
    self.busy = module.changing;
    self.title = @"热点共享";
    NSString *state = known ? (module.isSelected ? @"已开启" : @"已关闭") : @"状态不可用";
    self.subtitle = module.actionError.length ? module.actionError :
        [NSString stringWithFormat:@"%@ · %@%@", state, IHControlSourceTitle(source),
         module.changing ? @" · 正在处理…" : @""];
    // 状态通知不应反复拆建系统菜单，避免展开期间重置测量与滚动位置。
    NSString *selection = source ?: @"";
    if ([self.displayedSource isEqual:selection] && self.menuItemCount == 4) return;
    self.displayedSource = selection;
    NSArray *sources = @[@"auto", @"cellular", @"wifi", @"vpn"];
    NSArray *details = @[@"跟随当前连接，优先 VPN，其次 Wi-Fi，最后蜂窝", @"通过手机蜂窝网络转发", @"通过手机当前 Wi-Fi 上游转发", @"通过已连接的 VPN 共享"];
    NSMutableArray *items = [NSMutableArray new];
    __weak IHControlModule *weakModule = module;
    for (NSUInteger index = 0; index < sources.count; index++) {
        NSString *key = sources[index];
        CCUIMenuModuleItem *item = [[CCUIMenuModuleItem alloc] initWithTitle:IHControlSourceTitle(key) identifier:key handler:^BOOL {
            [weakModule selectSource:key];
            // 不让系统提前切换勾选；只有后台确认后的模式才会选中。
            return NO;
        }];
        item.subtitle = details[index];
        item.selected = known && [source isEqual:key];
        [items addObject:item];
    }
    [self setMenuItems:items];
}
@end

@implementation IHControlModule
- (instancetype)init {
    self = [super init];
    if (self) {
        _notificationToken = -1;
        _requestQueue = dispatch_queue_create("com.newbie.ioshotspot.cc.ipc", DISPATCH_QUEUE_SERIAL);
        __weak IHControlModule *weakSelf = self;
        int result = notify_register_dispatch("com.newbie.ioshotspot.changed", &_notificationToken, dispatch_get_main_queue(), ^(int token) {
            [weakSelf reloadActualState];
        });
        if (result != NOTIFY_STATUS_OK) _notificationToken = -1;
        dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf reloadActualState]; });
    }
    return self;
}
- (void)dealloc {
    if (_notificationToken >= 0) notify_cancel(_notificationToken);
}
- (UIImage *)iconGlyph {
    UIImageSymbolConfiguration *configuration = [UIImageSymbolConfiguration configurationWithPointSize:24 weight:UIImageSymbolWeightRegular];
    return [[UIImage systemImageNamed:@"personalhotspot" withConfiguration:configuration] imageWithRenderingMode:UIImageRenderingModeAlwaysTemplate];
}
- (UIImage *)selectedIconGlyph { return [self iconGlyph]; }
- (UIImage *)glyphImage { return [self iconGlyph]; }
- (UIColor *)selectedColor { return UIColor.systemGreenColor; }
- (BOOL)isSelected { return self.actualSelected; }
- (UIViewController<CCUIContentModuleContentViewController> *)contentViewController {
    if (!self.menuController) {
        IHControlMenuController *controller = [[IHControlMenuController alloc] initWithNibName:nil bundle:nil];
        controller.module = self;
        controller.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
        // 底板由控制中心宿主提供，避免收起后叠加一层圆形材质。
        controller.shouldProvideOwnPlatter = NO;
        controller.useTrailingCheckmarkLayout = YES;
        // iOS 15 没有这个可选布局接口，不能中断模块的首次构建。
        if ([controller respondsToSelector:@selector(setUseTrailingInset:)]) controller.useTrailingInset = YES;
        controller.useTallLayout = YES;
        [controller setUseIndentedLayout:YES];
        controller.glyphImage = self.iconGlyph;
        controller.selectedGlyphImage = self.selectedIconGlyph;
        controller.glyphColor = UIColor.whiteColor;
        controller.selectedGlyphColor = self.selectedColor;
        // 让系统按四个菜单项及副标题的实际高度测量，不固定可见行数。
        self.menuController = controller;
        controller.displayedSource = nil;
        [controller updateMenu];
    }
    return self.menuController;
}
- (UIViewController *)backgroundViewController { return nil; }
- (void)setContentModuleContext:(id)context {
    (void)self.contentViewController;
    self.menuController.contentModuleContext = context;
}
- (void)refreshState { [self.menuController updateMenu]; }
- (void)applyActualStatus:(NSDictionary *)status {
    BOOL valid = [status[@"ok"] boolValue] && [status[@"hotspotOn"] isKindOfClass:NSNumber.class] && IHSourceModeSupported(status[@"source"]);
    self.actualStatus = valid ? status : nil;
    if (valid) self.actualSelected = [status[@"hotspotOn"] boolValue];
    [self refreshState];
}
- (void)reloadActualState {
    if (self.reading) { self.refreshPending = YES; return; }
    self.reading = YES;
    __weak IHControlModule *weakSelf = self;
    dispatch_async(self.requestQueue, ^{
        NSError *error = nil;
        NSDictionary *status = IHRequest(@{@"command": @"status"}, &error);
        dispatch_async(dispatch_get_main_queue(), ^{
            IHControlModule *module = weakSelf;
            if (!module) return;
            module.reading = NO;
            if ([status[@"ok"] boolValue] &&
                (![module.actualStatus[@"source"] isEqual:status[@"source"]] ||
                 [module.actualStatus[@"hotspotOn"] boolValue] != [status[@"hotspotOn"] boolValue])) {
                // 外部入口更改热点或模式后，清除上一次操作留下的过期提示。
                module.actionError = nil;
            }
            [module applyActualStatus:status];
            if (module.refreshPending) {
                module.refreshPending = NO;
                [module reloadActualState];
            }
        });
    });
}
- (void)setSelected:(BOOL)selected {
    // 不提前点亮开关；重复点击也不翻转重试，只执行明确的开启或关闭。
    if (!self.requestQueue || self.changing) return;
    self.changing = YES;
    self.actionError = nil;
    [self refreshState];
    __weak IHControlModule *weakSelf = self;
    dispatch_async(self.requestQueue, ^{
        NSError *error = nil;
        NSDictionary *response = IHSetHotspotFromControlCenter(selected, &error);
        NSDictionary *status = IHRequest(@{@"command": @"status"}, NULL);
        BOOL failed = ![response[@"ok"] boolValue] || ![status[@"ok"] boolValue];
        dispatch_async(dispatch_get_main_queue(), ^{
            IHControlModule *module = weakSelf;
            if (!module) return;
            module.changing = NO;
            module.actionError = failed ? (response[@"error"] ?: error.localizedDescription ?: @"无法确认热点状态，请稍后重试。") : nil;
            [module applyActualStatus:status];
            if (failed) {
                // 只打开应用查看后台返回的真实错误，不再次发起热点切换。
                [UIApplication.sharedApplication openURL:[NSURL URLWithString:@"ios-hotspot://status"] options:@{} completionHandler:nil];
            }
        });
    });
}
- (void)selectSource:(NSString *)source {
    if (!self.requestQueue || self.changing) return;
    self.changing = YES;
    self.actionError = nil;
    [self refreshState];
    __weak IHControlModule *weakSelf = self;
    dispatch_async(self.requestQueue, ^{
        NSError *error = nil;
        NSDictionary *response = IHSetSourceFromControlCenter(source, &error);
        NSDictionary *status = IHRequest(@{@"command": @"status"}, NULL);
        BOOL failed = ![response[@"ok"] boolValue] || ![status[@"ok"] boolValue];
        dispatch_async(dispatch_get_main_queue(), ^{
            IHControlModule *module = weakSelf;
            if (!module) return;
            module.changing = NO;
            module.actionError = failed ? (response[@"error"] ?: error.localizedDescription ?: @"无法确认共享模式，请稍后重试。") : nil;
            [module applyActualStatus:status];
        });
    });
}
@end
