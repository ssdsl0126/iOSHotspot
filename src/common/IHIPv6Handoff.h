#pragma once
#import "IHNativeVPNProtocol.h"

#define IHIPv6PrefixHistoryPath [IHDataDirectory stringByAppendingPathComponent:@"ipv6-prefix-history.json"]

// 只记录本机热点曾通告的/64，供下一轮原生RA将旧地址标为弃用。
static NSString *IHIPv6Prefix(NSString *text) {
    if(![text isKindOfClass:NSString.class])return nil;
    NSArray *parts=[text componentsSeparatedByString:@"/"];
    if(parts.count>2||(parts.count==2&&![parts[1] isEqual:@"64"]))return nil;
    struct in6_addr address={0};
    if(inet_pton(AF_INET6,[parts[0] UTF8String],&address)!=1)return nil;
    if((address.s6_addr[0]&0xe0)!=0x20&&(address.s6_addr[0]&0xfe)!=0xfc)return nil;
    memset(address.s6_addr+8,0,8);char buffer[INET6_ADDRSTRLEN];
    return inet_ntop(AF_INET6,&address,buffer,sizeof(buffer))?[@(buffer) stringByAppendingString:@"/64"]:nil;
}
static NSArray<NSString *> *IHIPv6RAPrefixes(NSString *text) {
    if(![text isKindOfClass:NSString.class]||text.length>32768)return @[];
    NSRegularExpression *expression=[NSRegularExpression regularExpressionWithPattern:@"(?:^|:)addr([0-9]*)=\"([^\"]+)\"" options:0 error:nil];
    NSMutableArray *prefixes=[NSMutableArray new];
    for(NSTextCheckingResult *match in [expression matchesInString:text options:0 range:NSMakeRange(0,text.length)]){
        NSString *index=[text substringWithRange:[match rangeAtIndex:1]];
        NSRegularExpression *length=[NSRegularExpression regularExpressionWithPattern:[NSString stringWithFormat:@"(?:^|:)prefixlen%@#64(?=:|$)",index] options:0 error:nil];
        if(![length firstMatchInString:text options:0 range:NSMakeRange(0,text.length)])continue;
        NSString *prefix=IHIPv6Prefix([text substringWithRange:[match rangeAtIndex:2]]);
        if(prefix&&![prefixes containsObject:prefix])[prefixes addObject:prefix];
    }
    return prefixes;
}
static NSArray<NSString *> *IHIPv6CurrentRAPrefixes(NSString *text) {
    if(!text||text.length>32768)return @[];
    // Wi-Fi原生配置使用addr，VPN适配使用addr0；其余编号均为退役前缀。
    NSRegularExpression *expression=[NSRegularExpression regularExpressionWithPattern:@"(?:^|:)addr(?:0)?=\"([^\"]+)\"" options:0 error:nil];
    NSMutableArray *current=[NSMutableArray new];
    for(NSTextCheckingResult *match in [expression matchesInString:text options:0 range:NSMakeRange(0,text.length)]){
        NSString *prefix=IHIPv6Prefix([text substringWithRange:[match rangeAtIndex:1]]);if(prefix&&![current containsObject:prefix])[current addObject:prefix];
    }
    return current;
}
static NSString *IHIPv6ReadRA(void) {
    int fd=open("/Library/Preferences/SystemConfiguration/com.apple.mis.rtadvd.conf",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return nil;struct stat st={0};
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid||st.st_nlink!=1||st.st_size<1||st.st_size>32768){close(fd);return nil;}
    NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)st.st_size];size_t offset=0;
    while(offset<data.length){ssize_t n=read(fd,(char*)data.mutableBytes+offset,data.length-offset);if(n<0&&errno==EINTR)continue;if(n<=0)break;offset+=(size_t)n;}
    close(fd);return offset==data.length?[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding]:nil;
}
static NSArray<NSString *> *IHIPv6RetiredPrefixes(void) {
    NSDictionary *history=IHNativeReadJSON(IHIPv6PrefixHistoryPath);
    NSMutableArray *result=[NSMutableArray new];
    if([history[@"version"] isEqual:@1]&&[history[@"prefixes"] isKindOfClass:NSArray.class])
        for(id value in history[@"prefixes"]){NSString *prefix=IHIPv6Prefix(value);if(prefix&&![result containsObject:prefix]&&result.count<16)[result addObject:prefix];}
    return result;
}
static void IHRecordIPv6Prefixes(void) {
    NSString *text=IHIPv6ReadRA();if(!text)return;
    // 仅将本轮主前缀移到队尾，不能把退役通告中的旧前缀重新当作当前前缀。
    NSArray *current=IHIPv6CurrentRAPrefixes(text);
    if(!current.count)return;
    NSMutableArray *all=[IHIPv6RetiredPrefixes() mutableCopy];
    for(NSString *prefix in current){[all removeObject:prefix];[all addObject:prefix];}
    while(all.count>16)[all removeObjectAtIndex:0];
    IHNativeWriteJSON(IHIPv6PrefixHistoryPath,@{@"version":@1,@"prefixes":all});
}
static NSString *IHIPv6DeprecateRA(NSString *text,NSArray<NSString *> *retired) {
    if(!text||text.length>32768)return nil;
    NSArray *lines=[text componentsSeparatedByString:@"\n"];NSMutableArray *output=[NSMutableArray new];
    for(NSUInteger i=0;i<lines.count;){
        NSString *line=lines[i++];NSRange colon=[line rangeOfString:@":"];
        NSString *name=colon.location==NSNotFound?nil:[line substringToIndex:colon.location];
        BOOL managed=name&&[name hasPrefix:@"bridge"]&&IHNativeInterfaceName(name);
        if(!managed){[output addObject:line];continue;}
        NSMutableArray *block=[NSMutableArray arrayWithObject:[line substringFromIndex:colon.location+1]];
        while(i<lines.count&&([lines[i] hasPrefix:@"\t"]||[lines[i] hasPrefix:@" "]))[block addObject:lines[i++]];
        NSString *caps=[[[block componentsJoinedByString:@""] stringByReplacingOccurrencesOfString:@"\\" withString:@""] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        caps=[caps stringByReplacingOccurrencesOfString:@"\t" withString:@""];
        NSArray *active=IHIPv6RAPrefixes(caps);NSUInteger next=0;
        NSRegularExpression *indices=[NSRegularExpression regularExpressionWithPattern:@"(?:^|:)addr([0-9]*)=" options:0 error:nil];
        for(NSTextCheckingResult *match in [indices matchesInString:caps options:0 range:NSMakeRange(0,caps.length)])next=MAX(next,[[caps substringWithRange:[match rangeAtIndex:1]] integerValue]+1);
        if(!active.count||next>32){[output addObject:line];for(NSUInteger j=1;j<block.count;j++)[output addObject:block[j]];continue;}
        NSMutableString *updated=[caps mutableCopy];if(![updated hasSuffix:@":"])[updated appendString:@":"];
        // Darwin客户端限制一条RA中的ND选项数。原生通告已有链路地址、MTU、
        // 当前前缀及DNS；最多附带4个退役前缀，并优先保留最近切换的来源。
        // 同时遵守原生rtadvd的1024字节配置条目缓冲区，包含名称和续行缩进。
        NSUInteger added=active.count-1;
        for(NSString *raw in [retired reverseObjectEnumerator]){
            NSString *prefix=IHIPv6Prefix(raw);if(!prefix||[active containsObject:prefix]||next>=32||added>=4)continue;
            NSString *address=[prefix componentsSeparatedByString:@"/"][0];
            // RFC 4862立即应用preferred lifetime=0；保留当前前缀，不放宽NAT范围。
            NSString *entry=[NSString stringWithFormat:@"addr%lu=\"%@\":prefixlen%lu#64:pinfoflags%lu#192:vltime%lu#0:pltime%lu#0:",(unsigned long)next,address,(unsigned long)next,(unsigned long)next,(unsigned long)next,(unsigned long)next];
            if([[NSString stringWithFormat:@"%@:\t%@%@",name,updated,entry] lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>1023)break;
            [updated appendString:entry];next++;added++;
        }
        [output addObject:[NSString stringWithFormat:@"%@:\\\n\t%@",name,updated]];
    }
    NSString *result=[output componentsJoinedByString:@"\n"];return result.length<=32768?result:nil;
}
static BOOL IHPrepareIPv6HandoffRA(void) {
    NSString *text=IHIPv6ReadRA();if(!text)return NO;
    // 在原生服务生成当前配置时即更新先后顺序，避免快速自动切换丢失旧来源。
    IHRecordIPv6Prefixes();
    NSString *updated=IHIPv6DeprecateRA(text,IHIPv6RetiredPrefixes());if(!updated)return NO;if([updated isEqual:text])return YES;
    NSString *path=@"/Library/Preferences/SystemConfiguration/com.apple.mis.rtadvd.conf";
    struct stat st={0};if(lstat(path.fileSystemRepresentation,&st)||!S_ISREG(st.st_mode)||st.st_uid||st.st_nlink!=1)return NO;
    NSString *temporary=[path stringByAppendingFormat:@".handoff-%d-%@",getpid(),NSUUID.UUID.UUIDString];
    NSData *data=[updated dataUsingEncoding:NSUTF8StringEncoding];int fd=open(temporary.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return NO;
    size_t offset=0;while(offset<data.length){ssize_t n=write(fd,(const char*)data.bytes+offset,data.length-offset);if(n<0&&errno==EINTR)continue;if(n<=0)break;offset+=(size_t)n;}
    BOOL okay=offset==data.length&&!fchown(fd,st.st_uid,st.st_gid)&&!fchmod(fd,st.st_mode&0777)&&!fsync(fd);close(fd);
    if(okay&&!rename(temporary.fileSystemRepresentation,path.fileSystemRepresentation))return YES;unlink(temporary.fileSystemRepresentation);return NO;
}
