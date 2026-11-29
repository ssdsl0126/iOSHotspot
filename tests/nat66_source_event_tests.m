#import "../src/daemon/IHNetwork.m"
// 只验证系统通知到生产网络对象的缓存失效链路；不初始化真实网络后端。
@interface SourceEventNetwork:IHNetwork @end
@implementation SourceEventNetwork
- (void)refresh {}
@end
static int checks;
static void Check(BOOL value,const char *message){if(!value){fprintf(stderr,"FAIL %s\n",message);exit(1);}checks++;}
int main(void){@autoreleasepool{
 IHNetwork *network=[SourceEventNetwork alloc];[network setValue:@(-1) forKey:@"batteryToken"];
 __block int notifications=0;network.changed=^{notifications++;};
 NSUInteger generation=network.ipv6SourceGeneration;
 storeChanged(NULL,(__bridge CFArrayRef)@[@"com.apple.MobileInternetSharing"],(__bridge void*)network);
 Check(notifications==1&&network.ipv6SourceGeneration==generation,"共享人数或状态变化保留选址缓存，仍通知普通状态刷新");
 storeChanged(NULL,(__bridge CFArrayRef)@[@"State:/Network/Interface/en0/IPv6"],(__bridge void*)network);
 Check(notifications==2&&network.ipv6SourceGeneration==generation+1,"真实系统IPv6通知使选址代次递增");
 storeChanged(NULL,(__bridge CFArrayRef)@[@"State:/Network/Global/IPv6",@"State:/Network/Interface/en0/Link"],(__bridge void*)network);
 Check(notifications==3&&network.ipv6SourceGeneration==generation+2,"同一批地址和路由变化合并为一次选址失效");
 storeChanged(NULL,(__bridge CFArrayRef)@[@"State:/Network/Service/fixture/Statistics"],(__bridge void*)network);
 Check(network.ipv6SourceGeneration==generation+2,"流量统计变化不导致额外选址socket");
 printf("%d NAT66 source event checks passed\n",checks);return 0;
}}
