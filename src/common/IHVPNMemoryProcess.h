#pragma once
#import <Foundation/Foundation.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
extern int proc_pidpath(int, void *, uint32_t);
extern int proc_listallpids(void *, int);
extern int proc_pid_rusage(int, int, rusage_info_t *);

static NSDictionary *IHVPNProcessIdentity(pid_t pid, NSCache *cache) {
    char pathBytes[4096] = {0};
    if (pid <= 1 || proc_pidpath(pid, pathBytes, sizeof(pathBytes)) <= 0 || !strstr(pathBytes, ".appex/")) return nil;
    NSString *path = @(pathBytes);
    id bundle = [cache objectForKey:path];
    if (!bundle) {
        NSRange marker = [path rangeOfString:@".appex/" options:NSBackwardsSearch];
        if (marker.location == NSNotFound) return nil;
        NSString *directory = [path substringToIndex:marker.location + 6];
        NSString *plist = [directory stringByAppendingPathComponent:@"Info.plist"];
        struct stat info = {0};
        NSDictionary *metadata = nil;
        if (!stat(plist.fileSystemRepresentation, &info) && S_ISREG(info.st_mode) && info.st_size > 0 && info.st_size <= 256 * 1024)
            metadata = [NSDictionary dictionaryWithContentsOfFile:plist];
        id extension = metadata[@"NSExtension"];
        id point = [extension isKindOfClass:NSDictionary.class] ? extension[@"NSExtensionPointIdentifier"] : nil;
        id executable = metadata[@"CFBundleExecutable"], identifier = metadata[@"CFBundleIdentifier"];
        BOOL vpn = [point isKindOfClass:NSString.class] && [@[@"com.apple.networkextension.packet-tunnel", @"com.apple.networkextension.app-proxy"] containsObject:point];
        BOOL matching = [executable isKindOfClass:NSString.class] && [[directory stringByAppendingPathComponent:executable] isEqual:path];
        bundle = vpn && matching && [identifier isKindOfClass:NSString.class] ? identifier : NSNull.null;
        [cache setObject:bundle forKey:path];
    }
    if (bundle == NSNull.null) return nil;
    struct rusage_info_v0 usage = {0};
    if (proc_pid_rusage(pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage)) return nil;
    return @{@"pid":@(pid), @"path":path, @"bundleID":bundle, @"name":path.lastPathComponent,
             @"startAbstime":@(usage.ri_proc_start_abstime), @"footprintBytes":@(usage.ri_phys_footprint)};
}
static BOOL IHVPNProcessMatches(NSDictionary *identity) {
    struct rusage_info_v0 usage = {0}; char path[4096] = {0};
    pid_t pid = [identity[@"pid"] intValue];
    return !proc_pid_rusage(pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage) &&
           usage.ri_proc_start_abstime == [identity[@"startAbstime"] unsignedLongLongValue] &&
           proc_pidpath(pid, path, sizeof(path)) > 0 && [identity[@"path"] isEqual:@(path)];
}
