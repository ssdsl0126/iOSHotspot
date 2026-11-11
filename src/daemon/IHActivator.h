#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// 官方 Activator 只允许在 SpringBoard 注册自定义监听器。
// 本项目禁止该注入，因此此组件只核实依赖和宿主能力，绝不假报动作已注册。
@interface IHActivator : NSObject
@property(nonatomic, readonly) BOOL available;
@property(nonatomic, readonly, copy) NSDictionary *diagnostics;
- (instancetype)init;
- (void)refreshAvailability;
@end

NS_ASSUME_NONNULL_END
