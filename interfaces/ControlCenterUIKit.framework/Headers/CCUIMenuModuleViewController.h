#pragma once
#import <ControlCenterUIKit/CCUIContentModule.h>

// 系统控制中心原生按钮、菜单及菜单项，布局、材质和勾选均由系统负责。
@interface CCUIButtonModuleViewController : UIViewController<CCUIContentModuleContentViewController>
@property(nonatomic, strong) UIImage *glyphImage;
@property(nonatomic, strong) UIImage *selectedGlyphImage;
@property(nonatomic, strong) UIColor *glyphColor;
@property(nonatomic, strong) UIColor *selectedGlyphColor;
@property(nonatomic, getter=isSelected) BOOL selected;
@property(nonatomic, readonly, getter=isExpanded) BOOL expanded;
- (void)buttonTapped:(id)sender forEvent:(UIEvent *)event;
- (void)willTransitionToExpandedContentMode:(BOOL)expanded;
- (void)didTransitionToExpandedContentMode:(BOOL)expanded;
@end

@interface CCUIMenuModuleItem : NSObject
@property(nonatomic, copy) NSString *subtitle;
@property(nonatomic, getter=isSelected) BOOL selected;
- (instancetype)initWithTitle:(NSString *)title identifier:(NSString *)identifier handler:(BOOL (^)(void))handler;
@end

@interface CCUIMenuModuleViewController : CCUIButtonModuleViewController
@property(nonatomic, strong) id contentModuleContext;
@property(nonatomic, copy) NSString *subtitle;
@property(nonatomic, getter=isBusy) BOOL busy;
@property(nonatomic) BOOL shouldProvideOwnPlatter;
@property(nonatomic) BOOL useTrailingCheckmarkLayout;
@property(nonatomic) BOOL useTrailingInset;
@property(nonatomic) BOOL useTallLayout;
@property(nonatomic) NSUInteger minimumMenuItems;
@property(nonatomic) CGFloat visibleMenuItems;
@property(nonatomic, readonly) NSUInteger menuItemCount;
- (BOOL)shouldBeginTransitionToExpandedContentModule;
- (void)setMenuItems:(NSArray<CCUIMenuModuleItem *> *)items;
- (void)contentModuleWillTransitionToExpandedContentMode:(BOOL)expanded;
- (void)setUseIndentedLayout:(BOOL)indented;
@end
