#import "../src/common/IHLiveSharing.h"
#import "../src/common/IHIPv6Handoff.h"
static NSArray *testRetiredPrefixes;
static NSArray *TestRetiredPrefixes(void){return testRetiredPrefixes?:@[];}
static int TestGetIfAddrs(struct ifaddrs **output){
 static struct ifaddrs entry;static struct sockaddr_in6 address;
 memset(&entry,0,sizeof(entry));memset(&address,0,sizeof(address));
 address.sin6_len=sizeof(address);address.sin6_family=AF_INET6;inet_pton(AF_INET6,"fe80::1",&address.sin6_addr);
 entry.ifa_name="bridge100";entry.ifa_addr=(struct sockaddr*)&address;*output=&entry;return 0;
}
static void TestFreeIfAddrs(struct ifaddrs *head){(void)head;}
// 只替换外部接口与历史读取，直接验收生产RA生成入口。
#define getifaddrs TestGetIfAddrs
#define freeifaddrs TestFreeIfAddrs
#define IHIPv6RetiredPrefixes TestRetiredPrefixes
#import "../src/common/IHLiveIPv6RA.h"
#undef getifaddrs
#undef freeifaddrs
#undef IHIPv6RetiredPrefixes
static int checks;
static void Check(BOOL value,const char *message){if(!value){fprintf(stderr,"FAIL %s\n",message);exit(1);}checks++;}
int main(){@autoreleasepool{
 NSDictionary *policy=@{@"liveNonce":@"current",@"upstream":@"utun7",@"source":@"vpn",@"liveInterfaceIndex":@24,@"liveGateOpen":@YES};
 NSDictionary *bridge=@{@"name":@"bridge100",@"index":@26,@"natSource":@"172.20.10.1/28"};
 NSDictionary *ack=@{@"nonce":@"current",@"upstream":@"utun7",@"callbackComplete":@YES,@"nat44Committed":@YES,@"dnsActivated":@YES,@"dnsInterfaceIndex":@24,@"natSources":@[@"172.20.10.1/28"]};
 Check(IHLiveAcknowledgementMatches(policy,ack,@[bridge]),"当前代次的原生回调和实际内桥网段均确认才可放行");
 for(NSDictionary *change in @[@{@"nonce":@"old"},@{@"upstream":@"en0"},@{@"callbackComplete":@NO},@{@"nat44Committed":@NO},@{@"callbackComplete":NSNull.null},@{@"natSources":@"172.20.10.1/28"},@{@"natSources":@[]},@{@"natSources":@[@"192.168.64.1/24"]}]){
  NSMutableDictionary *wrong=[ack mutableCopy];[wrong addEntriesFromDictionary:change];Check(!IHLiveAcknowledgementMatches(policy,wrong,@[bridge]),"旧回执、错误出口、未完成事务及旧网段均不得放行");
 }
 Check(!IHLiveAcknowledgementMatches(policy,ack,@[]),"空内桥不能当作保持无线成功");
 Check(!IHLiveAcknowledgementMatches(policy,ack,@[bridge,@{@"natSource":@"192.168.65.1/24"}]),"多内桥必须全部获得原生NAT回执");
 Check(IHLiveGatePolicy(policy,AF_INET,YES),"有效出口仅开放IPv4");
 Check(!IHLiveGatePolicy(policy,AF_INET,NO),"路由失配时即使缓存授权开门也必须暂停");
 Check(!IHLiveGatePolicy(policy,AF_INET6,YES),"VPN IPv4模式不得开放IPv6");
 NSMutableDictionary *paused=[policy mutableCopy];paused[@"liveGateOpen"]=@NO;
 Check(!IHLiveGatePolicy(paused,AF_INET,YES),"切换期间原生迟到写入不得重开转发");
 NSMutableDictionary *wifi=[policy mutableCopy];wifi[@"source"]=@"wifi";wifi[@"liveIPv6Ready"]=@YES;
 Check(IHLiveGatePolicy(wifi,AF_INET6,YES),"真实Wi-Fi原生IPv6前缀共享不受VPN IPv4选项误伤");
 NSMutableDictionary *cellular=[wifi mutableCopy];cellular[@"source"]=@"cellular";cellular[@"upstream"]=@"pdp_ip0";cellular[@"vpnIPv6"]=@NO;
 Check(IHLiveGatePolicy(cellular,AF_INET6,YES),"蜂窝直接共享有IPv6授权时不受VPN选项误伤");
 Check(!IHLiveGatePolicy(cellular,AF_INET6,NO),"蜂窝实际路由失配时IPv6仍须关闭");
 cellular[@"liveIPv6Ready"]=@NO;Check(!IHLiveGatePolicy(cellular,AF_INET6,YES),"蜂窝IPv6未就绪时不得放行");
 wifi[@"liveIPv6Ready"]=@NO;Check(!IHLiveGatePolicy(wifi,AF_INET6,YES),"无有效Wi-Fi IPv6路由时保持IPv6关闭");
 NSMutableDictionary *dual=[policy mutableCopy];dual[@"vpnIPv6"]=@YES;dual[@"liveIPv6Ready"]=@YES;dual[@"liveIPv6Prefix"]=@"fd12:3456:789a::/64";
 dual[@"liveNAT66Address"]=@"2001:db8::1234";
 Check(IHLiveGatePolicy(dual,AF_INET6,YES),"有效VPN双栈授权可开放IPv6");
 Check(!IHLiveAcknowledgementMatches(dual,ack,@[bridge]),"双栈出口缺少NAT66回执不得开放");
 NSString *prefix=IHLiveIPv6Prefix(dual,bridge[@"natSource"]);Check(prefix!=nil,"实际内桥网段可派生固定ULA");
 Check([prefix isEqual:IHLiveIPv6Prefix(dual,@"172.20.10.6/28")],"同一IPv4网段内的地址对应相同ULA");
 Check(![prefix isEqual:IHLiveIPv6Prefix(dual,@"172.20.10.17/28")],"不同内网网段使用独立ULA");
 NSMutableDictionary *dualAck=[ack mutableCopy];dualAck[@"nat66Committed"]=@YES;dualAck[@"nat66Prefixes"]=@[prefix];
 Check(!IHLiveAcknowledgementMatches(dual,dualAck,@[bridge]),"双栈回执缺少实际NAT源地址时不得放行");
 dualAck[@"nat66Address"]=@"2001:db8::5678";
 Check(!IHLiveAcknowledgementMatches(dual,dualAck,@[bridge]),"临时地址换代后旧源地址的NAT回执不得放行");
 dualAck[@"nat66Address"]=dual[@"liveNAT66Address"];
 Check(IHLiveAcknowledgementMatches(dual,dualAck,@[bridge]),"本轮两个地址族与对应前缀全部确认后允许开放");
 dualAck[@"nat66Prefixes"]=@[@"fd11::/64"];Check(!IHLiveAcknowledgementMatches(dual,dualAck,@[bridge]),"其它会话的NAT66前缀不能放行");
 NSString *ra=@"bridge100:\\\n\t:maxinterval#135:rltime#1800:addr0=\"2409::\":prefixlen0#64:pinfoflags0#192:vltime0#100:pltime0#100:rdnssaddr0=\"fe80::1\":mtu#1492:\n";
 NSString *updated=IHLiveRAConfiguration(ra,dual,@[bridge]);
 Check(updated&&[IHIPv6CurrentRAPrefixes(updated) isEqual:@[prefix]],"通告只保留无线会话固定前缀");
 Check([updated containsString:@"rdnssaddr0=\"fe80::1\""]&&[updated containsString:@"mtu#1492"],"通告转换完整保留原生DNS与MTU");
 NSMutableDictionary *wifiDual=[dual mutableCopy];wifiDual[@"source"]=@"wifi";
 Check([IHLiveRAConfiguration(ra,wifiDual,@[bridge]) isEqual:updated],"切换Wi-Fi与VPN不更改客户端前缀");
 testRetiredPrefixes=@[@"fd5d:1b69:5f8:c14e::/64",prefix];
 NSString *managed=IHLiveServiceRAConfiguration(dual,@[bridge]);
 Check([managed containsString:@"addr1=\"fd5d:1b69:5f8:c14e::\":prefixlen1#64:pinfoflags1#192:vltime1#0:pltime1#0:"],"自有RA同样退役上次冷启动或固定VPN模式的旧ULA");
 Check([IHIPv6CurrentRAPrefixes(managed) isEqual:@[prefix]]&&[managed containsString:@"pltime0#3600"],"退役旧地址时保留当前ULA和正常首选寿命");
 Check([managed isEqual:IHLiveServiceRAConfiguration(wifiDual,@[bridge])],"只更换VPN或Wi-Fi出口时RA配置保持一致，无需重建通告进程");
 Check([managed containsString:@"rdnssaddr0=\"fe80::1\""]&&[managed containsString:@"mtu#1280"],"退役处理保留本轮默认路由器、DNS与MTU");
 testRetiredPrefixes=@[];
 Check(IHIPv6RAPrefixes(IHLiveServiceRAConfiguration(dual,@[bridge])).count==1,"没有历史前缀时不添加多余PIO");
 Check(!IHLiveIPv6Prefix(dual,@"172.20.10.1/0")&&!IHLiveIPv6Prefix(dual,@"172.20.10.1/x"),"拒绝无效热点网段");
 printf("%d live sharing checks passed\n",checks);return 0;
}}
