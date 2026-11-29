#import <Foundation/Foundation.h>
@interface IHNetwork : NSObject
@property(nonatomic, copy) void (^changed)(void);
@property(nonatomic, readonly) NSDictionary *snapshot;
@property(nonatomic, readonly) BOOL available;
@property(nonatomic, readonly) NSString *error;
@property(nonatomic, readonly) NSUInteger ipv6SourceGeneration;
- (instancetype)initForHotspotControl;
- (void)refresh;
- (BOOL)setHotspot:(BOOL)on error:(NSError **)error;
- (BOOL)stopHotspotUntil:(double)deadline error:(NSError **)error;
- (NSDictionary *)captureBaseline;
- (BOOL)restoreBaseline:(NSDictionary *)baseline error:(NSError **)error;
- (NSDictionary *)interfaceCounters;
- (NSInteger)batteryPercent;
@end
