#import <Foundation/Foundation.h>

// 控制中心开启时自动启用插件，关闭时只停止热点。
FOUNDATION_EXPORT NSDictionary * _Nullable IHSetHotspotFromControlCenter(BOOL selected, NSError * _Nullable * _Nullable error);

// 仅在热点关闭且状态可确认时更改来源，不启停热点或插件。
FOUNDATION_EXPORT NSDictionary * _Nullable IHSetSourceFromControlCenter(NSString * _Nonnull source, NSError * _Nullable * _Nullable error);
