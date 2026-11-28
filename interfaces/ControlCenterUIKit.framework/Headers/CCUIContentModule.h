#pragma once
#import <UIKit/UIKit.h>

// 只声明系统模块宿主协议，具体界面由系统控制器实现。
@protocol CCUIContentModuleContentViewController <NSObject>
@property(nonatomic, readonly) CGFloat preferredExpandedContentHeight;
@property(nonatomic, readonly) CGFloat preferredExpandedContentWidth;
@property(nonatomic, readonly) BOOL providesOwnPlatter;
@optional
- (BOOL)shouldBeginTransitionToExpandedContentModule;
- (BOOL)shouldFinishTransitionToExpandedContentModule;
- (void)willTransitionToExpandedContentMode:(BOOL)expanded;
- (void)didTransitionToExpandedContentMode:(BOOL)expanded;
- (void)controlCenterWillPresent;
- (void)controlCenterDidDismiss;
@end

@protocol CCUIContentModule <NSObject>
@property(nonatomic, readonly) UIViewController<CCUIContentModuleContentViewController> *contentViewController;
@optional
@property(nonatomic, readonly) UIViewController *backgroundViewController;
@end
