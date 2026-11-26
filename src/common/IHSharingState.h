#pragma once
#import <Foundation/Foundation.h>
#import "IHInterfaceMedia.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <string.h>

// UState只表示开启意图；内侧接口尚未发布时不能宣称服务已经可用。
static inline BOOL IHSharingIsReady(NSDictionary *sharing) {
    return [sharing[@"State"] isKindOfClass:NSNumber.class]&&[sharing[@"State"] intValue]==1023&&
        [sharing[@"UState"] isKindOfClass:NSNumber.class]&&[sharing[@"UState"] intValue]==1023&&
        [sharing[@"InternalInterfaces"] isKindOfClass:NSArray.class]&&[sharing[@"InternalInterfaces"] count]>0;
}

// SC先发布关闭时，无线口和网桥可能仍在执行旧会话的清理。
static inline BOOL IHSharingKernelInterfacesQuiet(struct ifaddrs *head,BOOL allowInactiveAP) {
    for(struct ifaddrs *p=head;p;p=p->ifa_next){
        if(!p->ifa_name||!(p->ifa_flags&(IFF_UP|IFF_RUNNING)))continue;
        const char *name=p->ifa_name;
        if(name[0]=='a'&&name[1]=='p'&&name[2]>='0'&&name[2]<='9'){
            const char *suffix=name+2;while(*suffix>='0'&&*suffix<='9')suffix++;
            if(!*suffix&&!(allowInactiveAP&&IHInterfaceMediaInactive(name)))return NO;
        }
        if(strncmp(name,"bridge",6)||!p->ifa_addr||p->ifa_addr->sa_family!=AF_INET)continue;
        uint32_t address=ntohl(((struct sockaddr_in*)p->ifa_addr)->sin_addr.s_addr);
        if(address&&(address>>16)!=0xa9fe)return NO;
    }
    return YES;
}
static inline BOOL IHSharingKernelInterfacesDown(struct ifaddrs *head) {
    // 启动中的AP即使媒体尚未活动，也不能被当作可重试的空壳。
    return IHSharingKernelInterfacesQuiet(head,NO);
}

static inline BOOL IHSharingHasNoClients(NSDictionary *sharing) {
    id hosts=sharing[@"Hosts"];id current=[hosts isKindOfClass:NSDictionary.class]?hosts[@"Current"]:nil;
    return [current isKindOfClass:NSNumber.class]&&[current integerValue]==0;
}
static inline BOOL IHSharingInterfaceName(id name) {
    if(![name isKindOfClass:NSString.class]||![name length]||strlen([name UTF8String])>=IFNAMSIZ)return NO;
    NSCharacterSet *invalid=[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"] invertedSet];
    return [name rangeOfCharacterFromSet:invalid].location==NSNotFound;
}
static inline NSDictionary *IHSharingInterfaceIdentities(NSDictionary *sharing) {
    NSMutableDictionary *identities=[NSMutableDictionary new];
    if(!IHSharingIsReady(sharing))return identities;
    for(id name in sharing[@"InternalInterfaces"])if(IHSharingInterfaceName(name)){
        unsigned index=if_nametoindex([name UTF8String]);if(index)identities[name]=@(index);
    }
    return identities;
}
static inline BOOL IHSharingRecordedInterfacesQuiet(NSDictionary *sharing,NSDictionary *identities,struct ifaddrs *head) {
    if(![sharing[@"InternalInterfaces"] isKindOfClass:NSArray.class])return NO;
    NSMutableSet *names=[NSMutableSet setWithArray:sharing[@"InternalInterfaces"]];[names addObjectsFromArray:identities.allKeys?:@[]];
    for(id name in names){
        if(!IHSharingInterfaceName(name))return NO;
        unsigned expected=[identities[name] unsignedIntValue],current=if_nametoindex([name UTF8String]);
        // 名称已被下一轮接口复用时，不能把新接口当成本轮已清理的对象。
        if(expected&&current&&expected!=current)return NO;
        BOOL found=NO;
        for(struct ifaddrs *p=head;p;p=p->ifa_next)if(p->ifa_name&&!strcmp(p->ifa_name,[name UTF8String])){
            found=YES;if(p->ifa_flags&(IFF_UP|IFF_RUNNING))return NO;
        }
        if(current&&!found)return NO;
    }
    return YES;
}
static inline BOOL IHSharingRetiredControl(NSDictionary *sharing) {
    // 关闭状态1022也可能保留已销毁的网桥名称，须与关闭意图、客户端和内核状态共同核实。
    if(![sharing[@"UState"] isEqual:@1022]||![@[@1020,@1021,@1022] containsObject:sharing[@"State"]?:@0]||
       !IHSharingHasNoClients(sharing)||![sharing[@"InternalInterfaces"] isKindOfClass:NSArray.class]||
       ![sharing[@"ExternalInterfaces"] isKindOfClass:NSArray.class])return NO;
    for(id name in sharing[@"InternalInterfaces"])if(!IHSharingInterfaceName(name))return NO;
    return YES;
}

// SC内桥发布可晚于AP上线；只有内核也确实没有共享接口时，才允许清理开启状态的空壳。
static inline BOOL IHSharingEmptyWithoutKernelInterfaces(NSDictionary *sharing,struct ifaddrs *head) {
    return [sharing[@"State"] isEqual:@1023]&&[sharing[@"UState"] isEqual:@1023]&&
        [sharing[@"InternalInterfaces"] isKindOfClass:NSArray.class]&&[sharing[@"InternalInterfaces"] count]==0&&
        [sharing[@"Hosts"][@"Current"] integerValue]==0&&IHSharingKernelInterfacesDown(head);
}
static inline BOOL IHSharingIsEmptyWithoutKernelInterfaces(NSDictionary *sharing) {
    struct ifaddrs *head=NULL;if(getifaddrs(&head))return NO;
    BOOL empty=IHSharingEmptyWithoutKernelInterfaces(sharing,head);freeifaddrs(head);return empty;
}

// 不可用状态中的开启意图不代表服务仍存活；同时核实SC和公开内核接口。
static inline BOOL IHSharingUnavailableWithoutBridge(NSDictionary *sharing,struct ifaddrs *head) {
    if(![sharing[@"State"] isKindOfClass:NSNumber.class]||
       ![@[@1020,@1021] containsObject:sharing[@"State"]]||
       ![sharing[@"UState"] isKindOfClass:NSNumber.class]||
       ![@[@1022,@1023] containsObject:sharing[@"UState"]]||
       ![sharing[@"Hosts"] isKindOfClass:NSDictionary.class]||
       ![sharing[@"Hosts"][@"Current"] isKindOfClass:NSNumber.class]||
       [sharing[@"Hosts"][@"Current"] integerValue]!=0)return NO;
    for(NSString *key in @[@"InternalInterfaces",@"ExternalInterfaces"])
        if(![sharing[key] isKindOfClass:NSArray.class]||[sharing[key] count])return NO;
    for(struct ifaddrs *p=head;p;p=p->ifa_next){
        if(!p->ifa_name||!p->ifa_addr||strncmp(p->ifa_name,"bridge",6)||
           p->ifa_addr->sa_family!=AF_INET||
           (p->ifa_flags&(IFF_UP|IFF_RUNNING))!=(IFF_UP|IFF_RUNNING))continue;
        uint32_t address=ntohl(((struct sockaddr_in*)p->ifa_addr)->sin_addr.s_addr);
        if(address&&(address>>16)!=0xa9fe)return NO;
    }
    return IHSharingKernelInterfacesDown(head);
}
static inline BOOL IHSharingIsUnavailableEmpty(NSDictionary *sharing) {
    struct ifaddrs *head=NULL;if(getifaddrs(&head))return NO;
    BOOL stopped=IHSharingUnavailableWithoutBridge(sharing,head);freeifaddrs(head);return stopped;
}
// 缺失、未知或仍有服务的状态不视为清理完成。
static inline BOOL IHSharingIsStoppedWithInterfaces(NSDictionary *sharing,NSDictionary *identities) {
    struct ifaddrs *head=NULL;if(getifaddrs(&head))return NO;
    BOOL stopped=([sharing[@"UState"] isKindOfClass:NSNumber.class]&&
        [sharing[@"UState"] intValue]==1022&&
        [sharing[@"InternalInterfaces"] isKindOfClass:NSArray.class]&&
        [sharing[@"InternalInterfaces"] count]==0)||IHSharingRetiredControl(sharing)||IHSharingUnavailableWithoutBridge(sharing,head);
    // 仅在关闭意图明确、没有客户端时，允许已不活动但仍保留UP标志的AP对象。
    BOOL inactiveAllowed=[sharing[@"UState"] isEqual:@1022]&&IHSharingHasNoClients(sharing);
    stopped=stopped&&IHSharingRecordedInterfacesQuiet(sharing,identities,head)&&IHSharingKernelInterfacesQuiet(head,inactiveAllowed);freeifaddrs(head);return stopped;
}
static inline BOOL IHSharingIsStopped(NSDictionary *sharing) {
    return IHSharingIsStoppedWithInterfaces(sharing,@{});
}
