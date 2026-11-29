#pragma once
#import "IHSharingRuntime.h"
#import "IHSharingState.h"
#import "IHNAT66Source.h"
#include <arpa/inet.h>
#include <sys/file.h>

// 发布放行授权和看门狗撤权必须串行，避免旧快照覆盖刚写入的转发状态。
static int IHLiveLockForwarding(void){
 int fd=open(IHLiveForwardingLockPath.fileSystemRepresentation,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return -1;
 struct stat st={0};
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid||st.st_nlink!=1||(st.st_mode&0777)!=0600){close(fd);errno=EPERM;return -1;}
 if(flock(fd,LOCK_EX|LOCK_NB)){int code=errno;close(fd);errno=code;return -1;}return fd;
}
static void IHLiveUnlockForwarding(int fd){if(fd>=0){flock(fd,LOCK_UN);close(fd);}}

// 同一无线会话内使用独立ULA，前缀不随Wi-Fi或VPN地址变化。
static NSString *IHLiveIPv6Prefix(NSDictionary *policy,NSString *source){
 NSString *seed=policy[@"liveIPv6Prefix"];if(![seed isKindOfClass:NSString.class]||![source isKindOfClass:NSString.class])return nil;
 NSArray *base=[seed componentsSeparatedByString:@"/"],*parts=[source componentsSeparatedByString:@"/"];
 struct in6_addr prefix={0};struct in_addr ipv4={0};
 if(base.count!=2||![base[1] isEqual:@"64"]||inet_pton(AF_INET6,[base[0] UTF8String],&prefix)!=1||prefix.s6_addr[0]!=0xfd||parts.count!=2||inet_pton(AF_INET,[parts[0] UTF8String],&ipv4)!=1)return nil;
 NSScanner *scanner=[NSScanner scannerWithString:parts[1]];int length=0;if(![scanner scanInt:&length]||!scanner.isAtEnd||length<1||length>32)return nil;
 uint32_t network=ntohl(ipv4.s_addr)&(UINT32_MAX<<(32-length));
 uint32_t hash=2166136261u;for(int i=0;i<4;i++)hash=(hash^((network>>(i*8))&255))*16777619u;hash=(hash^(unsigned)length)*16777619u;
 prefix.s6_addr[6]=(hash>>8)&255;prefix.s6_addr[7]=hash&255;memset(prefix.s6_addr+8,0,8);
 char text[INET6_ADDRSTRLEN];return inet_ntop(AF_INET6,&prefix,text,sizeof(text))?[@(text) stringByAppendingString:@"/64"]:nil;
}
static NSString *IHLiveIPv6Gateway(NSString *prefix){
 if(![prefix isKindOfClass:NSString.class])return nil;NSArray *parts=[prefix componentsSeparatedByString:@"/"];struct in6_addr address={0};
 if(parts.count!=2||![parts[1] isEqual:@"64"]||inet_pton(AF_INET6,[parts[0] UTF8String],&address)!=1||address.s6_addr[0]!=0xfd)return nil;
 memset(address.s6_addr+8,0,8);address.s6_addr[15]=1;char text[INET6_ADDRSTRLEN];return inet_ntop(AF_INET6,&address,text,sizeof(text))?@(text):nil;
}
static BOOL IHLiveWantsIPv6(NSDictionary *policy){
 return [@[@"wifi",@"cellular"] containsObject:policy[@"source"]?:@""]||([policy[@"source"] isEqual:@"vpn"]&&[policy[@"vpnIPv6"] isEqual:@YES]);
}

// 无线生命周期独立于出口授权；只接受当前守护进程发布的本轮选择。
static NSDictionary *IHLiveRuntime(void){
 NSDictionary *value=IHNativeReadJSON(IHSourceRuntimePath);
 if(![value[@"liveSwitch"] isEqual:@1]||![value[@"version"] isEqual:@1]||![value[@"enabled"] isEqual:@YES]||
    ![value[@"liveNonce"] isKindOfClass:NSString.class]||![value[@"liveNonce"] length]||
    !IHNativeInterfaceName(value[@"upstream"])||!IHNativeProcess([value[@"daemonPID"] intValue],"ioshotspotd"))return nil;
 if(![@[@"wifi",@"vpn",@"cellular"] containsObject:value[@"source"]?:@""])return nil;
 NSString *name=value[@"upstream"];
 if([value[@"source"] isEqual:@"wifi"]&&![name isEqual:@"en0"])return nil;
 if([value[@"source"] isEqual:@"vpn"]&&!IHKernelVPNName(name))return nil;
 if([value[@"source"] isEqual:@"cellular"]&&(![name hasPrefix:@"pdp_ip"]||name.length<=6||
    [[name substringFromIndex:6] rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location!=NSNotFound))return nil;
 return value;
}
static BOOL IHLiveInterfaceIdentityReady(NSDictionary *value){
 if(!value.count)return NO;NSString *name=value[@"upstream"];
 unsigned index=if_nametoindex(name.UTF8String);if(!index||index!=[value[@"liveInterfaceIndex"] unsignedIntValue])return NO;
 if([value[@"source"] isEqual:@"vpn"]){
  return IHNativeBindingMatches(value[@"vpnBinding"],IHKernelVPNBinding(),NO);
 }
 if([value[@"source"] isEqual:@"wifi"]&&![IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue])return NO;
 return YES;
}
static BOOL IHLiveIdentityReady(NSDictionary *value){
 return IHLiveInterfaceIdentityReady(value)&&IHKernelRoutesMatch([value[@"liveInterfaceIndex"] unsignedIntValue],NO);
}
// 无线初始化可与系统路由发布并行；放行数据仍使用上面的完整路由身份检查。
static BOOL IHLiveStartIdentityReady(NSDictionary *value){
 if(!IHLiveInterfaceIdentityReady(value))return NO;
 if([value[@"liveRadioRequested"] isEqual:@YES]&&[value[@"liveGateOpen"] isEqual:@NO])return YES;
 return IHKernelRoutesMatch([value[@"liveInterfaceIndex"] unsignedIntValue],NO);
}
static BOOL IHLiveGatePolicy(NSDictionary *value,int family,BOOL identityReady){
 return [value[@"liveGateOpen"] isEqual:@YES]&&identityReady&&
  (family==AF_INET||(family==AF_INET6&&IHLiveWantsIPv6(value)&&[value[@"liveIPv6Ready"] isEqual:@YES]));
}
static BOOL IHLiveGateAllows(NSDictionary *value,int family){
 BOOL identity=IHLiveIdentityReady(value);
 if(family==AF_INET6)identity=identity&&IHKernelRoutesMatch([value[@"liveInterfaceIndex"] unsignedIntValue],YES)&&
  IHNAT66AddressAssigned(value[@"upstream"],value[@"liveNAT66Address"])&&
  (![value[@"source"] isEqual:@"vpn"]||IHNativeBindingMatches(value[@"vpnBinding"],IHKernelVPNBinding(),YES));
 return IHLiveGatePolicy(value,family,identity);
}
static NSArray *IHLiveKernelBridgeInventory(NSArray *names){
 struct ifaddrs *head=NULL;if(getifaddrs(&head))return @[];NSMutableArray *result=[NSMutableArray new];
 if(!names){NSMutableSet *found=[NSMutableSet new];for(struct ifaddrs *p=head;p;p=p->ifa_next)if(p->ifa_name&&!strncmp(p->ifa_name,"bridge",6))[found addObject:@(p->ifa_name)];names=found.allObjects;}
 for(NSString *name in names){
  if(![name isKindOfClass:NSString.class]||![name hasPrefix:@"bridge"]||!IHNativeInterfaceName(name))continue;
  for(struct ifaddrs *p=head;p;p=p->ifa_next){
   if(!p->ifa_addr||!p->ifa_netmask||strcmp(p->ifa_name,name.UTF8String)||p->ifa_addr->sa_family!=AF_INET||
      (p->ifa_flags&(IFF_UP|IFF_RUNNING))!=(IFF_UP|IFF_RUNNING))continue;
   struct in_addr address=((struct sockaddr_in*)p->ifa_addr)->sin_addr,mask=((struct sockaddr_in*)p->ifa_netmask)->sin_addr;
   uint32_t a=ntohl(address.s_addr),m=ntohl(mask.s_addr);if(!a||(a>>16)==0xa9fe||!m)continue;
   unsigned prefix=0;uint32_t remaining=m;while(remaining&0x80000000u){prefix++;remaining<<=1;}if(remaining)continue;
   char text[INET_ADDRSTRLEN],network[INET_ADDRSTRLEN];struct in_addr net={.s_addr=htonl(a&m)};
   if(inet_ntop(AF_INET,&address,text,sizeof(text))&&inet_ntop(AF_INET,&net,network,sizeof(network)))
    [result addObject:@{@"name":name,@"index":@(if_nametoindex(name.UTF8String)),@"address":@(text),@"network":[NSString stringWithFormat:@"%s/%u",network,prefix],@"natSource":[NSString stringWithFormat:@"%s/%u",text,prefix]}];
  }
 }
 freeifaddrs(head);return result;
}
static NSArray *IHLiveBridgeInventory(void){
 NSDictionary *sharing=IHKernelVPNStore(@"com.apple.MobileInternetSharing");
 NSArray *names=[sharing[@"InternalInterfaces"] isKindOfClass:NSArray.class]?sharing[@"InternalInterfaces"]:@[];
 return IHLiveKernelBridgeInventory(names);
}
static BOOL IHLiveAcknowledgementMatches(NSDictionary *policy,NSDictionary *ack,NSArray *bridges){
 if(!bridges.count||![ack[@"nonce"] isEqual:policy[@"liveNonce"]]||![ack[@"upstream"] isEqual:policy[@"upstream"]]||
    ![ack[@"callbackComplete"] isEqual:@YES]||![ack[@"nat44Committed"] isEqual:@YES])return NO;
 NSSet *sources=[ack[@"natSources"] isKindOfClass:NSArray.class]?[NSSet setWithArray:ack[@"natSources"]]:[NSSet new];
 for(NSDictionary *bridge in bridges)if(![sources containsObject:bridge[@"natSource"]?:@""])return NO;
 if([policy[@"liveIPv6Ready"] isEqual:@YES]){
  NSSet *prefixes=[ack[@"nat66Prefixes"] isKindOfClass:NSArray.class]?[NSSet setWithArray:ack[@"nat66Prefixes"]]:[NSSet new];
  if(![ack[@"nat66Committed"] isEqual:@YES])return NO;
  if(!IHNAT66UsableAddress(policy[@"liveNAT66Address"])||![ack[@"nat66Address"] isEqual:policy[@"liveNAT66Address"]])return NO;
  NSMutableSet *unique=[NSMutableSet new];
  for(NSDictionary *bridge in bridges){NSString *prefix=IHLiveIPv6Prefix(policy,bridge[@"natSource"]);if(!prefix||[unique containsObject:prefix]||![prefixes containsObject:prefix])return NO;[unique addObject:prefix];}
 }
 return YES;
}
static void IHLiveRecordState(NSDictionary *policy,NSDictionary *changes){
 if(!policy.count)return;
 @synchronized(NSFileManager.defaultManager){
  NSMutableDictionary *value=[IHNativeReadJSON(IHLiveSharingStatePath) mutableCopy]?:[NSMutableDictionary new];
  if(![value[@"nonce"] isEqual:policy[@"liveNonce"]])[value removeAllObjects];
  NSMutableDictionary *merged=[changes mutableCopy];
  for(NSString *key in @[@"natSources",@"nat66Prefixes"])if([changes[key] isKindOfClass:NSArray.class]){
   NSMutableSet *items=[NSMutableSet setWithArray:[value[key] isKindOfClass:NSArray.class]?value[key]:@[]];[items addObjectsFromArray:changes[key]];merged[key]=items.allObjects;
  }
  [value addEntriesFromDictionary:merged];value[@"nonce"]=policy[@"liveNonce"];value[@"upstream"]=policy[@"upstream"];value[@"pid"]=@(getpid());value[@"time"]=@(NSDate.date.timeIntervalSince1970);
  IHNativeWriteRuntimeJSON(IHLiveSharingStatePath,value);
 }
}
