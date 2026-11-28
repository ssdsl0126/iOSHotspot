#pragma once
#import "IHLiveSharing.h"
#import "IHIPv6Handoff.h"

// 原生rtadvd仍负责通告；只在具名派生入口提供本轮固定前缀。
static NSString *IHLiveRAConfiguration(NSString *text,NSDictionary *policy,NSArray *bridges){
 if(!text||text.length>32768||!bridges.count)return nil;
 NSMutableDictionary *prefixes=[NSMutableDictionary new];NSMutableSet *unique=[NSMutableSet new];
 for(NSDictionary *bridge in bridges){NSString *prefix=IHLiveIPv6Prefix(policy,bridge[@"natSource"]);
  if(!prefix||[unique containsObject:prefix])return nil;prefixes[bridge[@"name"]]=prefix;[unique addObject:prefix];}
 NSArray *lines=[text componentsSeparatedByString:@"\n"];NSMutableArray *output=[NSMutableArray new];NSMutableSet *seen=[NSMutableSet new];
 for(NSUInteger i=0;i<lines.count;){
  NSString *line=lines[i++];NSRange colon=[line rangeOfString:@":"];NSString *name=colon.location==NSNotFound?nil:[line substringToIndex:colon.location];
  NSString *prefix=prefixes[name?:@""];if(!prefix){[output addObject:line];continue;}
  NSMutableArray *block=[NSMutableArray arrayWithObject:[line substringFromIndex:colon.location+1]];
  while(i<lines.count&&([lines[i] hasPrefix:@"\t"]||[lines[i] hasPrefix:@" "]))[block addObject:lines[i++]];
  NSString *caps=[[[block componentsJoinedByString:@""] stringByReplacingOccurrencesOfString:@"\\" withString:@""] stringByReplacingOccurrencesOfString:@"\t" withString:@""];
  NSMutableArray *entries=[NSMutableArray new];
  NSArray *patterns=@[@"(?<=:)addr[0-9]*=\"[^\"]*\":?",@"(?<=:)(?:prefixlen|pinfoflags|vltime|pltime|vltimedecr|pltimedecr)[0-9]*[#=][^:]*:?"];
  for(NSString *pattern in patterns)caps=[caps stringByReplacingOccurrencesOfString:pattern withString:@"" options:NSRegularExpressionSearch range:NSMakeRange(0,caps.length)];
  BOOL router=NO;
  // 能力值中的IPv6冒号位于引号内，不能用普通字符串分割破坏RDNSS。
  NSMutableArray *tokens=[NSMutableArray new];BOOL quoted=NO;NSUInteger start=0;
  for(NSUInteger j=0;j<=caps.length;j++){
   unichar character=j<caps.length?[caps characterAtIndex:j]:':';if(character=='"')quoted=!quoted;
   if(character==':'&&!quoted){[tokens addObject:[caps substringWithRange:NSMakeRange(start,j-start)]];start=j+1;}
  }
  if(quoted)return nil;
  for(NSString *raw in tokens){NSString *entry=[raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];if(!entry.length)continue;
   if([entry hasPrefix:@"rltime#"]){entry=@"rltime#1800";router=YES;}[entries addObject:entry];}
  if(!router)[entries addObject:@"rltime#1800"];
  NSString *address=[prefix componentsSeparatedByString:@"/"][0];
  [entries addObjectsFromArray:@[[NSString stringWithFormat:@"addr0=\"%@\"",address],@"prefixlen0#64",@"pinfoflags0#192",@"vltime0#7200",@"pltime0#3600",@"vltimedecr0#false",@"pltimedecr0#false"]];
  NSString *updated=[NSString stringWithFormat:@"%@:\\\n\t:%@:\n",name,[entries componentsJoinedByString:@":"]];
  if([updated lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>1023)return nil;[output addObject:updated];[seen addObject:name];
 }
 if(seen.count!=prefixes.count)return nil;NSString *result=[output componentsJoinedByString:@"\n"];return result.length<=32768?result:nil;
}
static BOOL IHLiveWriteRA(NSString *text){
 NSString *path=@"/Library/Preferences/SystemConfiguration/com.apple.mis.rtadvd.conf";struct stat st={0};
 if(lstat(path.fileSystemRepresentation,&st)||!S_ISREG(st.st_mode)||st.st_uid||st.st_nlink!=1)return NO;
 NSData *data=[text dataUsingEncoding:NSUTF8StringEncoding];if(!data||data.length>32768)return NO;
 NSString *temporary=[path stringByAppendingFormat:@".live-%d-%@",getpid(),NSUUID.UUID.UUIDString];
 int fd=open(temporary.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return NO;
 size_t offset=0;while(offset<data.length){ssize_t n=write(fd,(const char*)data.bytes+offset,data.length-offset);if(n<0&&errno==EINTR)continue;if(n<=0)break;offset+=(size_t)n;}
 BOOL okay=offset==data.length&&!fchown(fd,st.st_uid,st.st_gid)&&!fchmod(fd,st.st_mode&0777)&&!fsync(fd);close(fd);
 if(okay&&!rename(temporary.fileSystemRepresentation,path.fileSystemRepresentation))return YES;unlink(temporary.fileSystemRepresentation);return NO;
}

// 通告绑定真实内桥和固定ULA；出口变化不改变地址、默认路由器或DNS入口。
static NSString *IHLiveServiceRAConfiguration(NSDictionary *policy,NSArray *bridges){
 if(!bridges.count)return nil;struct ifaddrs *head=NULL;if(getifaddrs(&head))return nil;
 NSMutableString *result=[NSMutableString new];NSMutableSet *used=[NSMutableSet new];BOOL valid=YES;
 for(NSDictionary *bridge in bridges){
  NSString *prefix=IHLiveIPv6Prefix(policy,bridge[@"natSource"]),*name=bridge[@"name"],*local=nil;
  if(!prefix||[used containsObject:prefix]){valid=NO;break;}[used addObject:prefix];
  for(struct ifaddrs *p=head;p;p=p->ifa_next){
   if(!p->ifa_addr||strcmp(p->ifa_name,name.UTF8String)||p->ifa_addr->sa_family!=AF_INET6)continue;
   struct in6_addr *a=&((struct sockaddr_in6*)p->ifa_addr)->sin6_addr;char text[INET6_ADDRSTRLEN];
   if(IN6_IS_ADDR_LINKLOCAL(a)&&inet_ntop(AF_INET6,a,text,sizeof(text))){local=@(text);break;}
  }
  if(!local){valid=NO;break;}
  [result appendFormat:@"%@:\\\n\t:maxinterval#10:mininterval#3:chlim#64:rltime#1800:\\\n\t:addr0=\"%@\":prefixlen0#64:pinfoflags0#192:vltime0#7200:pltime0#3600:\\\n\t:rdnssaddrs#1:rdnssaddr0=\"%@\":mtu#1280:\n",name,[prefix componentsSeparatedByString:@"/"][0],local];
 }
 freeifaddrs(head);
 // 冷启动或来源模式变化后，客户端仍可能保留旧ULA；自有通告同样复用原生前缀退役逻辑。
 // 当前前缀不随出口切换变化，因此日常VPN/Wi-Fi切换不会重建通告进程。
 return valid&&result.length<=32768?IHIPv6DeprecateRA(result,IHIPv6RetiredPrefixes()):nil;
}
