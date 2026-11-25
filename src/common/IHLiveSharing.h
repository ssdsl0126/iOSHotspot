#pragma once
#import "IHNativeVPNProtocol.h"
#import "IHSharingState.h"
#include <arpa/inet.h>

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
static BOOL IHLiveIdentityReady(NSDictionary *value){
 if(!value.count)return NO;NSString *name=value[@"upstream"];
 unsigned index=if_nametoindex(name.UTF8String);if(!index||index!=[value[@"liveInterfaceIndex"] unsignedIntValue])return NO;
 if([value[@"source"] isEqual:@"vpn"]){
  return IHNativeBindingMatches(value[@"vpnBinding"],IHKernelVPNBinding(),NO)&&IHKernelRoutesMatch(index,NO);
 }
 if([value[@"source"] isEqual:@"wifi"]&&![IHKernelVPNStore(@"State:/Network/Interface/en0/Link")[@"Active"] boolValue])return NO;
 return IHKernelRoutesMatch(index,NO);
}
static BOOL IHLiveGatePolicy(NSDictionary *value,int family,BOOL identityReady){
 return [value[@"liveGateOpen"] isEqual:@YES]&&identityReady&&
  (family==AF_INET||([value[@"source"] isEqual:@"wifi"]&&[value[@"liveWiFiIPv6"] isEqual:@YES]));
}
static BOOL IHLiveGateAllows(NSDictionary *value,int family){return IHLiveGatePolicy(value,family,IHLiveIdentityReady(value));}
static NSArray *IHLiveBridgeInventory(void){
 NSDictionary *sharing=IHKernelVPNStore(@"com.apple.MobileInternetSharing");
 NSArray *names=[sharing[@"InternalInterfaces"] isKindOfClass:NSArray.class]?sharing[@"InternalInterfaces"]:@[];
 struct ifaddrs *head=NULL;if(getifaddrs(&head))return @[];NSMutableArray *result=[NSMutableArray new];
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
static BOOL IHLiveAcknowledgementMatches(NSDictionary *policy,NSDictionary *ack,NSArray *bridges){
 if(!bridges.count||![ack[@"nonce"] isEqual:policy[@"liveNonce"]]||![ack[@"upstream"] isEqual:policy[@"upstream"]]||
    ![ack[@"callbackComplete"] isEqual:@YES]||![ack[@"nat44Committed"] isEqual:@YES])return NO;
 NSSet *sources=[ack[@"natSources"] isKindOfClass:NSArray.class]?[NSSet setWithArray:ack[@"natSources"]]:[NSSet new];
 for(NSDictionary *bridge in bridges)if(![sources containsObject:bridge[@"natSource"]?:@""])return NO;
 return YES;
}
static void IHLiveRecordState(NSDictionary *policy,NSDictionary *changes){
 if(!policy.count)return;
 @synchronized(NSFileManager.defaultManager){
  NSMutableDictionary *value=[IHNativeReadJSON(IHLiveSharingStatePath) mutableCopy]?:[NSMutableDictionary new];
  if(![value[@"nonce"] isEqual:policy[@"liveNonce"]])[value removeAllObjects];
  [value addEntriesFromDictionary:changes];value[@"nonce"]=policy[@"liveNonce"];value[@"upstream"]=policy[@"upstream"];value[@"pid"]=@(getpid());value[@"time"]=@(NSDate.date.timeIntervalSince1970);
  IHNativeWriteRuntimeJSON(IHLiveSharingStatePath,value);
 }
}
