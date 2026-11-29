#import "../src/common/IHWiFiInteraction.h"
#import "../src/common/IHWiFiAutoJoinPolicy.h"
static BOOL carActive,callActive;
static id currentSession;
static dispatch_semaphore_t initializationGate;
@interface ModernMonitor:NSObject
+ (id)sharedInstance;
- (BOOL)isCarPlay;
- (BOOL)isAnyCallInProgress;
- (BOOL)callInProgress;
@end
@implementation ModernMonitor
+ (id)sharedInstance{return [self new];}
- (BOOL)isCarPlay{return carActive;}
- (BOOL)isAnyCallInProgress{return callActive;}
- (BOOL)callInProgress{return NO;}
@end
@interface OldMonitor:NSObject
+ (id)sharedInstance;
- (BOOL)callInProgress;
@end
@implementation OldMonitor
+ (id)sharedInstance{return [self new];}
- (BOOL)callInProgress{return callActive;}
@end
@interface FakeCarSession:NSObject
- (id)initAndWaitUntilSessionUpdated;
- (id)currentSession;
@end
@implementation FakeCarSession
- (id)initAndWaitUntilSessionUpdated{if((self=[super init]))dispatch_semaphore_wait(initializationGate,DISPATCH_TIME_FOREVER);return self;}
- (id)currentSession{return currentSession;}
@end
@interface InvalidMonitor:NSObject
+ (id)sharedInstance;
- (NSInteger)isAnyCallInProgress;
@end
@implementation InvalidMonitor
+ (id)sharedInstance{return [self new];}
- (NSInteger)isAnyCallInProgress{return 0;}
@end
static int checks;
static void Check(BOOL value,const char *message){if(!value){fprintf(stderr,"FAIL %s\n",message);exit(1);}checks++;}
int main(){@autoreleasepool{
 BOOL car=NO,call=NO;__block int completions=0;
 IHWiFiInteraction *modern=[[IHWiFiInteraction alloc]initWithMonitorClass:ModernMonitor.class carSessionClass:Nil onReady:^{completions++;}];
 Check(modern.ready&&[modern.profile isEqual:@"native-monitor"],"现代系统直接使用已有状态入口");
 Check([modern readCarPlay:&car callActive:&call]&&!car&&!call,"现代状态读取成功");
 carActive=YES;callActive=YES;Check([modern readCarPlay:&car callActive:&call]&&car&&call,"优先使用现代完整通话和CarPlay状态，不误用旧通话getter");
 Check(completions==0,"现代路径不启动兼容会话初始化");
 carActive=NO;callActive=NO;initializationGate=dispatch_semaphore_create(0);
 IHWiFiInteraction *old=[[IHWiFiInteraction alloc]initWithMonitorClass:OldMonitor.class carSessionClass:FakeCarSession.class onReady:^{completions++;}];
 Check(old&&[old.profile isEqual:@"car-session-status"],"旧系统按能力选择具名CarKit会话入口");
 Check(!old.ready&&![old readCarPlay:&car callActive:&call],"初始化未完成时拒绝猜测CarPlay状态，保持原生扫描");
 dispatch_semaphore_signal(initializationGate);NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:2];while(!old.ready&&deadline.timeIntervalSinceNow>0)[NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:.01]];
 Check(old.ready&&[old readCarPlay:&car callActive:&call]&&!car&&!call,"初始化就绪后读取旧版状态");
 NSDictionary *policy=@{@"version":@1,@"enabled":@YES,@"sourceMode":@"auto"};
 Check(IHWiFiAutoJoinContextAllowed(policy,YES,YES,YES,NO,car,call),"空闲时才允许热点上游恢复扫描");
 currentSession=[NSObject new];Check([old readCarPlay:&car callActive:&call]&&car,"存在CarPlay会话时准确阻止扫描放行");
 Check(!IHWiFiAutoJoinContextAllowed(policy,YES,YES,YES,NO,car,call),"旧系统同样保留CarPlay保护");
 currentSession=nil;callActive=YES;Check([old readCarPlay:&car callActive:&call]&&!car&&call,"旧通话状态getter生效");
 Check(!IHWiFiAutoJoinContextAllowed(policy,YES,YES,YES,NO,car,call),"旧系统同样保留通话保护");
 callActive=NO;Check(![[IHWiFiInteraction alloc]initWithMonitorClass:OldMonitor.class carSessionClass:Nil onReady:nil],"缺失替代CarPlay状态源时拒绝安装");
 Check(![[IHWiFiInteraction alloc]initWithMonitorClass:InvalidMonitor.class carSessionClass:FakeCarSession.class onReady:nil],"同名方法签名错误时拒绝调用");
 Check(![[IHWiFiInteraction alloc]initWithMonitorClass:Nil carSessionClass:FakeCarSession.class onReady:nil],"缺失监测类时拒绝调用");
 printf("%d Wi-Fi interaction compatibility checks passed\n",checks);return 0;
}}
