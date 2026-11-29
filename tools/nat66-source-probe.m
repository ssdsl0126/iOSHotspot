// 只调用生产选址入口，不发网络探测包，不修改地址、路由或NAT。
#import "../src/common/IHNAT66Source.h"
int main(int argc,char **argv){@autoreleasepool{
 if(argc!=2)return 2;NSString *name=@(argv[1]);NSString *source=IHNAT66SourceAddress(name);
 NSDictionary *value=@{@"interface":name,@"source":source?:@"",@"assigned":@(source&&IHNAT66AddressAssigned(name,source)),@"method":@"kernel-bound-prefer-temporary"};
 NSData *data=[NSJSONSerialization dataWithJSONObject:value options:0 error:nil];puts([[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding].UTF8String);return source?0:1;
}}
