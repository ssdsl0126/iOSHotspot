#import <Foundation/Foundation.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdarg.h>
static int checks,closed,bound,preferred,connected;
static BOOL failSocket,failBind,failConnect,unsupportedPreference,addressPresent=YES;
static const char *selected="2001:db8::abcd";
static int OpenSocket(int family,int type,int protocol){return failSocket?-1:42;}
static unsigned InterfaceIndex(const char *name){return !strcmp(name,"en0")?14:0;}
static int FileControl(int fd,int command,...){return 0;}
static int SetOption(int fd,int level,int option,const void *value,socklen_t size){
 if(option==IPV6_BOUND_IF){bound=*(const unsigned*)value;if(failBind){errno=ENXIO;return -1;}return 0;}
 if(option==63){preferred=*(const int*)value;if(unsupportedPreference){errno=ENOPROTOOPT;return -1;}return 0;}
 errno=EINVAL;return -1;
}
static int ConnectSocket(int fd,const struct sockaddr *address,socklen_t length){connected++;return failConnect?-1:0;}
static int LocalAddress(int fd,struct sockaddr *address,socklen_t *length){struct sockaddr_in6 *source=(void*)address;memset(source,0,sizeof(*source));source->sin6_len=sizeof(*source);source->sin6_family=AF_INET6;inet_pton(AF_INET6,selected,&source->sin6_addr);*length=sizeof(*source);return 0;}
static int CloseSocket(int fd){closed++;return 0;}
static int GetAddresses(struct ifaddrs **head){static struct ifaddrs item;static struct sockaddr_in6 address;memset(&item,0,sizeof(item));memset(&address,0,sizeof(address));address.sin6_family=AF_INET6;inet_pton(AF_INET6,selected,&address.sin6_addr);item.ifa_name="en0";item.ifa_addr=(void*)&address;item.ifa_flags=IFF_UP|IFF_RUNNING;*head=addressPresent?&item:NULL;return 0;}
static void FreeAddresses(struct ifaddrs *head){}
#define socket OpenSocket
#define if_nametoindex InterfaceIndex
#define fcntl FileControl
#define setsockopt SetOption
#define connect ConnectSocket
#define getsockname LocalAddress
#define close CloseSocket
#define getifaddrs GetAddresses
#define freeifaddrs FreeAddresses
#import "../src/common/IHNAT66Source.h"
static void Check(BOOL value,const char *message){if(!value){fprintf(stderr,"FAIL %s\n",message);exit(1);}checks++;}
int main(void){@autoreleasepool{
 Check([IHNAT66SourceAddress(@"en0") isEqual:@"2001:db8::abcd"]&&bound==14&&preferred==1&&connected==1&&closed==1,"限定上游接口并请求临时地址偏好，所有成功路径关闭socket");
 selected="2001:db8::def0";Check([IHNAT66SourceAddress(@"en0") isEqual:@"2001:db8::def0"],"后续调用重新读取内核选址，不永久缓存临时地址");
 addressPresent=NO;Check(!IHNAT66SourceAddress(@"en0"),"内核选址后地址已从接口撤销时拒绝发布");addressPresent=YES;
 int before=closed;failBind=YES;Check(!IHNAT66SourceAddress(@"en0")&&closed==before+1,"接口绑定失败不回落到其它网络，且关闭socket");failBind=NO;
 before=closed;failConnect=YES;Check(!IHNAT66SourceAddress(@"en0")&&closed==before+1,"没有可用IPv6路由时返回未就绪");failConnect=NO;
 unsupportedPreference=YES;Check(IHNAT66SourceAddress(@"en0")!=nil,"系统不支持偏好选项时仍使用内核默认选址");unsupportedPreference=NO;
 failSocket=YES;Check(!IHNAT66SourceAddress(@"en0"),"socket资源不足时拒绝沿用旧地址");failSocket=NO;
 Check(!IHNAT66SourceAddress(@"missing")&&!IHNAT66SourceAddress(nil),"接口不存在或参数为空时不创建跨接口绑定");
 for(NSString *bad in @[@"::",@"::1",@"fe80::1",@"ff02::1",@"::ffff:192.0.2.1",@"invalid",@"192.0.2.1"])Check(!IHNAT66UsableAddress(bad),"排除不能用作NAT66源地址的地址类别");
 Check(IHNAT66UsableAddress(@"fd00::1"),"VPN上游允许其实际使用的ULA源地址");
 NSMutableDictionary *cache=[NSMutableDictionary new];int baseline=connected;
 Check([IHNAT66CachedSourceAddress(cache,@"en0",1,0) isEqual:@"2001:db8::def0"],"首次开启通过内核选址建立缓存");
 BOOL unchanged=YES;for(int index=1;index<=100;index++)unchanged&=[IHNAT66CachedSourceAddress(cache,@"en0",1,index*.25) isEqual:@"2001:db8::def0"];
 Check(unchanged,"地址未变时重复协调直接复用缓存");
 Check(connected==baseline+1,"连续100轮协调只建立一次选址socket，不每250毫秒重复查询");
 selected="2001:db8::abcd";
 Check([IHNAT66CachedSourceAddress(cache,@"en0",2,26) isEqual:@"2001:db8::abcd"]&&connected==baseline+2,"系统地址事件改变代次后立即重新选址");
 addressPresent=NO;
 Check(!IHNAT66CachedSourceAddress(cache,@"en0",2,27),"缓存地址已撤销时立即撤回，不等待下一次系统事件");
 baseline=connected;
 for(int index=1;index<=20;index++)IHNAT66CachedSourceAddress(cache,@"en0",2,27+index*.25);
 Check(connected==baseline+2,"无地址时使用本地退避，而非每轮创建socket");
 IHNAT66CachedSourceAddress(cache,@"en0",2,34);baseline=connected;
 IHNAT66CachedSourceAddress(cache,@"en0",2,1000);
 Check(connected==baseline,"本轮最多四次本地重试，停止后等待系统网络事件");
 addressPresent=YES;
 Check([IHNAT66CachedSourceAddress(cache,@"en0",3,1001) isEqual:@"2001:db8::abcd"]&&connected==baseline+1,"系统恢复地址后新的通知可解除有限重试状态");
 Check(IHNAT66SourceKeysChanged(@[@"State:/Network/Interface/en0/IPv6"]),"接口IPv6地址变化通知使选址缓存失效");
 Check(IHNAT66SourceKeysChanged(@[@"State:/Network/Global/IPv6",@"State:/Network/Interface/en0/Link"]),"默认出口和链路变化使缓存失效");
 Check(!IHNAT66SourceKeysChanged(@[@"com.apple.MobileInternetSharing",@"State:/Network/Service/test/Statistics"]),"热点人数和流量变化不触发重新选址");
 printf("%d NAT66 source checks passed\n",checks);return 0;
}}
