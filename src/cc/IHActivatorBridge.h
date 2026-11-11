#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// 仅由可选 CCSupport bundle 调用；不注入新的 SpringBoard tweak。
@interface IHActivatorBridge : NSObject
+ (instancetype)sharedBridge;
- (void)registerIfSupported;
// available 只代表三个监听器已在正确宿主注册并回读，不代表真机事件验收通过。
@property(nonatomic, readonly) BOOL available;
@property(nonatomic, readonly, copy) NSDictionary *diagnostics;
@end

NS_ASSUME_NONNULL_END
