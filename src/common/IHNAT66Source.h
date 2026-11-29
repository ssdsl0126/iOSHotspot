#pragma once
#import <Foundation/Foundation.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

static BOOL IHNAT66UsableAddress(NSString *text) {
    if (![text isKindOfClass:NSString.class]) return NO;
    struct in6_addr address;
    return inet_pton(AF_INET6, text.UTF8String, &address) == 1 &&
        !IN6_IS_ADDR_UNSPECIFIED(&address) && !IN6_IS_ADDR_LOOPBACK(&address) &&
        !IN6_IS_ADDR_LINKLOCAL(&address) && !IN6_IS_ADDR_MULTICAST(&address) &&
        !IN6_IS_ADDR_V4MAPPED(&address);
}

static BOOL IHNAT66AddressAssigned(NSString *name, NSString *text) {
    if (![name isKindOfClass:NSString.class] || !name.length || name.length >= IFNAMSIZ || !IHNAT66UsableAddress(text)) return NO;
    struct in6_addr address; inet_pton(AF_INET6, text.UTF8String, &address);
    struct ifaddrs *head = NULL;
    if (getifaddrs(&head)) return NO;
    BOOL found = NO;
    for (struct ifaddrs *item = head; item; item = item->ifa_next) {
        if (!item->ifa_addr || !item->ifa_name || item->ifa_addr->sa_family != AF_INET6 ||
            strcmp(item->ifa_name, name.UTF8String) ||
            (item->ifa_flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING)) continue;
        if (!memcmp(&((struct sockaddr_in6 *)item->ifa_addr)->sin6_addr, &address, sizeof(address))) { found = YES; break; }
    }
    freeifaddrs(head);
    return found;
}

static NSString *IHNAT66SourceAddress(NSString *name) {
    if (![name isKindOfClass:NSString.class] || !name.length || name.length >= IFNAMSIZ) return nil;
    unsigned index = if_nametoindex(name.UTF8String);
    if (!index) return nil;
    int fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return nil;
    NSString *result = nil;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &index, sizeof(index))) goto finished;
    // SDK 将该选项放在 RFC3542 宏后；使用相同的稳定 socket 选项值，不修改系统全局偏好。
    int preferTemporary = 1;
    if (setsockopt(fd, IPPROTO_IPV6, 63 /* IPV6_PREFER_TEMPADDR */, &preferTemporary, sizeof(preferTemporary)) &&
        errno != ENOPROTOOPT && errno != EINVAL) goto finished;
    struct sockaddr_in6 destination = {.sin6_len = sizeof(destination), .sin6_family = AF_INET6, .sin6_port = htons(443)};
    struct sockaddr_in6 source = {0}; socklen_t length = sizeof(source);
    // UDP connect 不发包，只借用内核的源地址选择，包含临时地址、DAD、弃用状态及接口约束。
    if (inet_pton(AF_INET6, "2600:1901:0:13e0::", &destination.sin6_addr) != 1 ||
        connect(fd, (struct sockaddr *)&destination, sizeof(destination)) ||
        getsockname(fd, (struct sockaddr *)&source, &length) || length != sizeof(source) || source.sin6_family != AF_INET6) goto finished;
    char text[INET6_ADDRSTRLEN];
    if (inet_ntop(AF_INET6, &source.sin6_addr, text, sizeof(text)) && IHNAT66AddressAssigned(name, @(text))) result = @(text);
finished:
    close(fd);
    return result;
}

// 地址、链路或网络配置变化才需要重新请求内核选址；流量和热点状态通知不影响选址缓存。
static BOOL IHNAT66SourceKeysChanged(NSArray *keys) {
    for (id value in keys) {
        if (![value isKindOfClass:NSString.class]) continue;
        NSString *key = value;
        if (![key hasPrefix:@"State:/Network/"] && ![key hasPrefix:@"Setup:/Network/"]) continue;
        if ([key hasSuffix:@"/IPv6"] || [key hasSuffix:@"/IPv4"] || [key hasSuffix:@"/Link"] ||
            [key hasSuffix:@"/Interface"]) return YES;
    }
    return NO;
}

static NSString *IHNAT66CachedSourceAddress(NSMutableDictionary *cache, NSString *name, NSUInteger generation, double now) {
    if (!cache) return nil;
    BOOL same = [cache[@"interface"] isEqual:name] && [cache[@"generation"] isEqual:@(generation)];
    if (same) {
        NSString *address = cache[@"address"];
        if (address.length && IHNAT66AddressAssigned(name, address)) return address;
        // 地址撤销即丢弃旧缓存；暂时无地址时只做有限的本地重试，不产生网络探测包。
        if (!address.length && ([cache[@"attempts"] unsignedIntValue] >= 4 || now < [cache[@"retryAfter"] doubleValue])) return nil;
        if (address.length) { [cache removeAllObjects]; same = NO; }
    }
    if (!same) { [cache removeAllObjects]; cache[@"interface"] = name?:@""; cache[@"generation"] = @(generation); }
    NSString *selected = IHNAT66SourceAddress(name);
    cache[@"address"] = selected?:@"";
    cache[@"attempts"] = @([cache[@"attempts"] unsignedIntValue] + 1);
    cache[@"retryAfter"] = @(now + 2);
    return selected;
}
