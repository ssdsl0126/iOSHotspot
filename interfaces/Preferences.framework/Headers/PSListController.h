#pragma once
#import <UIKit/UIKit.h>
// 不声明或访问系统私有实例字段，列表缓存由项目自己的属性管理。
@interface PSListController : UIViewController
@property(nonatomic, strong) NSMutableArray *specifiers;
- (void)reloadSpecifiers;
@end
