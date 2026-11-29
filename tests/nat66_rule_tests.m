#import "../src/common/IHLiveSharing.h"
static BOOL assigned=YES;
static BOOL AssignedAddress(NSString *name,NSString *source){return assigned&&[name isEqual:@"en0"]&&[source isEqual:@"2001:db8::1234"];}
static NSDictionary *runtime,*recorded;
static NSArray *bridges;
static BOOL identityReady=YES;
static NSDictionary *Runtime(void){return runtime;}
static NSArray *Bridges(NSArray *names){return bridges;}
static BOOL Identity(NSDictionary *value){return identityReady;}
static void RecordState(NSDictionary *value,NSDictionary *changes){recorded=changes;}
#define IHNAT66AddressAssigned AssignedAddress
#define IHLiveRuntime Runtime
#define IHLiveKernelBridgeInventory Bridges
#define IHLiveIdentityReady Identity
#define IHLiveRecordState RecordState
#import "../src/tweak/SharingHooks.m"
static xpc_object_t lastRule;
static int calls,checks;
static Boolean RecordRule(void *user,uintptr_t transaction,xpc_object_t rule){calls++;lastRule=rule;return true;}
static int creates,commits,clears,releases;
static BOOL acceptCommit=YES;
static uintptr_t ticket;
static void *Create(const char *domain,const char *anchor,dispatch_queue_t queue,void *callback){
 creates++;if(domain!=nativeSharingDomain||(anchor!=nativeBaseIPv4&&anchor!=nativeBaseIPv6&&anchor!=nativeSharedIPv4&&anchor!=nativeSharedIPv6))return NULL;
 return (void*)(uintptr_t)(100+creates);
}
static uintptr_t Begin(void *user){return ticket++;}
static Boolean Commit(void *user,uintptr_t transaction,uintptr_t flags,void *callback){commits++;return acceptCommit;}
static void Clear(void *user,uintptr_t transaction){clears++;}
static void Release(void *user,uintptr_t flags){releases++;}
static Boolean Delete(void *user,uintptr_t flags,void *callback){return YES;}
static void Check(BOOL value,const char *message){if(!value){fprintf(stderr,"FAIL %s\n",message);exit(1);}checks++;}
int main(void){@autoreleasepool{
 originalAddRule=RecordRule;
 NSDictionary *live=@{@"upstream":@"en0",@"liveIPv6Ready":@YES,@"liveNAT66Address":@"2001:db8::1234"};
 Check(addNAT66(NULL,42,live,@"fd12:3456:789a::/64")&&calls==1,"真实生产规则生成入口接受已确认的IPv6源地址");
 xpc_object_t nat=xpc_dictionary_get_value(lastRule,"nat-rdr-address");
 Check(!strcmp(xpc_dictionary_get_string(nat,"address-number"),"2001:db8::1234")&&!xpc_dictionary_get_value(nat,"address-dyninterface"),"NAT显式绑定本轮内核选址，避免PF动态池排除临时地址");
 Check(xpc_dictionary_get_uint64(lastRule,"family")==AF_INET6&&!strcmp(xpc_dictionary_get_string(lastRule,"interface"),"en0"),"规则地址族与出口接口保持一致");
 assigned=NO;Check(!addNAT66(NULL,42,live,@"fd12:3456:789a::/64")&&calls==1,"事务提交前地址已撤销时不得提交旧源地址");assigned=YES;
 Check(!addNAT66(NULL,42,live,@"2001:db8::/64")&&!addNAT66(NULL,42,live,@"fd12::/48"),"不得生成超出插件固定ULA范围的NAT66规则");
 NSMutableDictionary *ipv4=[live mutableCopy];ipv4[@"liveIPv6Ready"]=@NO;
 Check(addNAT66(NULL,42,ipv4,@"fd12:3456:789a::/64")&&calls==1,"IPv6暂不可用时不提交NAT66，也不阻止IPv4事务");
 originalCreate=Create;originalBegin=Begin;originalCommit=Commit;originalRelease=Release;originalDelete=Delete;clearRules=Clear;
 nativeSharingDomain="internet-sharing";nativeBaseIPv4="base_v4";nativeBaseIPv6="base_v6";
 nativeUsers=[NSMutableDictionary new];nativeTemplates=[NSMutableDictionary new];nativeRules=[NSMutableDictionary new];ruleSessions=[NSMutableDictionary new];
 bridges=@[@{@"name":@"bridge100",@"index":@33,@"natSource":@"172.20.10.1/28"}];
 runtime=@{@"upstream":@"en0",@"liveIPv6Ready":@YES,@"liveNAT66Address":@"2001:db8::1234",@"liveNonce":@"first",@"liveIPv6Prefix":@"fd12:3456:789a::/64"};
 void *user=createUser(nativeSharingDomain,"base_v4",dispatch_get_main_queue(),NULL);
 uintptr_t transaction=beginRules(user);xpc_object_t base=xpc_dictionary_create(NULL,NULL,0),from=xpc_dictionary_create(NULL,NULL,0);
 xpc_dictionary_set_uint64(base,"action",4);xpc_dictionary_set_uint64(base,"family",AF_INET);xpc_dictionary_set_string(base,"interface","en0");
 xpc_dictionary_set_string(from,"address-number","172.20.10.1/28");xpc_dictionary_set_value(base,"from",from);
 Check(addRule(user,transaction,base)&&commitRules(user,transaction,0,NULL),"原生事务经过真实生产包装器完成规则提交");
 IHNativeRuleTemplate *saved=nativeTemplates[@"internet-sharing/base_v4"];
 Check(saved.rules.count==1&&[saved.nonce isEqual:@"first"],"缓存只包含原始系统规则，不包含自动补充的NAT66，避免重复叠加");
 Check(transaction==0,"事务标识0也是有效的原生规则事务，必须保留其模板");
 int previousCreates=creates;
 Check(replayNativeRules(saved,runtime)&&creates==previousCreates&&saved.active,"原生仍持有句柄时复用未释放的公开句柄，不创建冲突的规则组");
 releaseUser(user,0);Check(!nativeUsers.count&&nativeTemplates.count==1,"原生句柄释放后只保留可重建的值与队列，不保留悬空指针");
 NSMutableDictionary *next=[runtime mutableCopy];next[@"liveNonce"]=@"second";runtime=next;
 Check(nativeTemplateMatches(saved,runtime,bridges),"同一接口同一无线会话支持地址换代时重建规则");
 int previous=commits;
 Check(replayNativeRules(saved,runtime)&&commits==previous+1&&[recorded[@"nat66Address"] isEqual:@"2001:db8::1234"],"换代通过具名接口建立新句柄和事务，真实NAT回执记录本轮源地址");
 Check(nativeTemplates[@"internet-sharing/base_v4"].rules.count==1,"多轮重放不把生成的NAT规则再次作为模板");
 next=[runtime mutableCopy];next[@"upstream"]=@"pdp_ip0";
 Check(!nativeTemplateMatches(saved,next,bridges),"跨上游不能重放旧原生模板");
 next=[runtime mutableCopy];next[@"liveIPv6Prefix"]=@"fd99::/64";
 Check(!nativeTemplateMatches(saved,next,bridges)&&!nativeTemplateMatches(saved,runtime,@[]),"无线会话前缀或内桥变化后拒绝旧模板");
 identityReady=NO;previous=commits;
 Check(!replayNativeRules(saved,runtime)&&commits==previous&&clears==1,"选定出口在重放期间失效时取消事务且不得生成成功回执");identityReady=YES;
 acceptCommit=NO;recorded=nil;
 Check(!replayNativeRules(saved,runtime)&&!recorded,"原生提交失败不能伪造NAT提交回执");acceptCommit=YES;
 user=createUser(nativeSharingDomain,"base_v4",dispatch_get_main_queue(),NULL);deleteRules(user,0,NULL);releaseUser(user,0);
 Check(!nativeTemplates.count,"原生删除热点规则时同时撤销模板，停机后不得复活旧NAT");
 user=createUser("other.domain","base_v4",dispatch_get_main_queue(),NULL);Check(!nativeUsers.count,"不缓存其它应用的PF规则组");releaseUser(user,0);
 nativeSharedIPv4="shared_v4";nativeSharedIPv6="shared_v6";
 Check(nativeAnchorNamed(@"shared_v4")==nativeSharedIPv4&&nativeAnchorNamed(@"base_v4")==nativeBaseIPv4,"规则组按具名导出常量匹配，同时支持真实基础/共享路径，不依赖系统版本");
 Check(!nativeAnchorNamed(@"network_isolation")&&!nativeAnchorNamed(nil),"其它规则组不纳入热点NAT重放");
 user=createUser(nativeSharingDomain,nativeSharedIPv4,dispatch_get_main_queue(),NULL);transaction=beginRules(user);recorded=nil;
 Check(addRule(user,transaction,base)&&commitRules(user,transaction,0,NULL),"真实shared_v4入口记录原生NAT44/NAT66提交");
 IHNativeRuleTemplate *shared=nativeTemplates[@"internet-sharing/shared_v4"];
 Check(shared.rules.count==1&&[recorded[@"nat44Committed"] boolValue],"共享规则组保留原始事务模板及NAT44回执，避免只缓存IPv6规则");
 releaseUser(user,0);next=[runtime mutableCopy];next[@"liveNonce"]=@"third";runtime=next;recorded=nil;
 Check(replayNativeRules(shared,runtime)&&[recorded[@"nat44Committed"] boolValue]&&[recorded[@"nat66Committed"] boolValue],"源地址换代后shared_v4真实重放同时补齐双栈回执，不能仅提交NAT66");
 Check([recorded[@"natSources"] containsObject:@"172.20.10.1/28"]&&[recorded[@"nat66Address"] isEqual:runtime[@"liveNAT66Address"]],"共享规则换代回执同时包含真实内桥及本轮源地址");
 user=createUser(nativeSharingDomain,nativeSharedIPv4,dispatch_get_main_queue(),NULL);deleteRules(user,0,NULL);releaseUser(user,0);
 Check(!nativeTemplates[@"internet-sharing/shared_v4"],"原生删除共享规则组后撤销缓存，不能重放已停止会话");
 const char *base4=nativeBaseIPv4;nativeBaseIPv4=NULL;
 Check(nativeAnchorNamed(@"shared_v4")==nativeSharedIPv4&&!nativeAnchorNamed(@"base_v4"),"只提供共享规则组能力时仍按实际Hook支持，不要求未使用的基础规则组符号");
 nativeBaseIPv4=base4;nativeSharedIPv4=NULL;nativeSharedIPv6=NULL;
 Check(!nativeAnchorNamed(@"shared_v4")&&nativeAnchorNamed(@"base_v4")==nativeBaseIPv4,"无共享常量的系统继续使用已有基础规则路径，不猜测缺失符号的值");
 printf("%d NAT66 rule checks passed\n",checks);return 0;
}}
