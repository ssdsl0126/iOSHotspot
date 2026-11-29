// 自动与VPN模式共用双栈共享，保留同一无线会话，通过misd的具名回调切换出口。
- (BOOL)usesLiveSharing {
 return [@[@"auto",@"vpn"] containsObject:_store.config[@"source"]?:@""];
}
- (void)ensureLiveTimer {
 if(_liveTimer)return;
 _liveTimer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());
 dispatch_source_set_timer(_liveTimer,dispatch_time(DISPATCH_TIME_NOW,250*NSEC_PER_MSEC),250*NSEC_PER_MSEC,20*NSEC_PER_MSEC);
 __weak IHService *weak=self;dispatch_source_set_event_handler(_liveTimer,^{[weak event];});dispatch_resume(_liveTimer);
}
- (void)closeLiveGate {
 _liveGateOpen=NO;_liveReadySince=0;
 NSError *error=nil;
 BOOL saved=[self writeSharingRuntimeEnabled:[_store.config[@"enabled"] boolValue] error:&error];[self blockSharingForwarding];
 if(!saved){
  _sharingFailed=YES;_lastError=error.localizedDescription?:@"无法撤回旧出口授权。";
  // 无法可靠撤权时不得保留可能恢复旧转发的会话。
  [_network setHotspot:NO error:nil];
 }
}
- (void)resetLiveSharing {
 if(_liveTimer){dispatch_source_cancel(_liveTimer);_liveTimer=nil;}
 _liveStartPending=NO;_liveStartRetried=NO;_liveWasOn=NO;_liveGateOpen=NO;_liveNonce=nil;_liveBridges=nil;_liveBinding=nil;_liveUpstream=nil;_liveInterfaceIndex=0;_liveReadySince=0;
 _liveIPv6Prefix=nil;_liveIPv6Ready=NO;
 _liveNAT66Address=nil;
 _nat66SourceCache=nil;
}
- (void)reconcileLiveSharing {
 NSDictionary *raw=_network.snapshot[@"sharing"];
 BOOL radio=IHSharingIsReady(raw),enabled=[_store.config[@"enabled"] boolValue];
 BOOL transport=[_network.snapshot[@"wifiConnected"] boolValue]||[_network.snapshot[@"cellularConnected"] boolValue];
 if(!enabled){if(_liveGateOpen)[self closeLiveGate];[self resetLiveSharing];return;}
 // 关闭失败或自动连接被拒绝后，迟到的系统通知不能恢复已撤回的开启请求。
 if(_sharingFailed&&!_sharingRequested){if(_liveGateOpen)[self closeLiveGate];return;}
 if(_liveWasOn&&!radio&&[raw[@"UState"] isEqual:@1022]&&!_liveStartPending)_sharingRequested=NO;
 if(radio||[raw[@"UState"] isEqual:@1023])_sharingRequested=YES;
 if(!_sharingRequested){if(_liveGateOpen)[self closeLiveGate];if(_waitingForUpstream)_lastError=@"";_waitingForUpstream=NO;[self resetLiveSharing];return;}
 [self ensureLiveTimer];
 // 自动连接完成前不能因另一个VPN先就绪而绕过目标服务校验。
 if(_vpnConnector.busy){[self closeLiveGate];return;}
 NSDictionary *identity=[self sharingDetection];NSString *target=identity[@"source"],*name=nil;
 NSDictionary *binding=[target isEqual:@"vpn"]?identity[@"binding"]:@{};
 if([target isEqual:@"vpn"])name=binding[@"interface"];
 else if([target isEqual:@"wifi"])name=@"en0";
 else{
  NSString *v4=IHKernelVPNStore(@"State:/Network/Global/IPv4")[@"PrimaryInterface"],*v6=IHKernelVPNStore(@"State:/Network/Global/IPv6")[@"PrimaryInterface"];
  if([v4 hasPrefix:@"pdp_ip"])name=v4;else if([v6 hasPrefix:@"pdp_ip"])name=v6;
 }
 if(!transport){
  [self closeLiveGate];
  // 上游切换会短暂撤销底层路由；只暂停数据，不用关闭AP来释放自动加入。
  // 同信道扫描已由具名自动加入Hook支持，保留无线会话及本轮身份等待恢复。
  _waitingForUpstream=YES;
  _lastError=@"正在等待上游 Wi-Fi 或蜂窝网络恢复，热点保持连接。";return;
 }
 _waitingForUpstream=NO;
 unsigned index=name.length?if_nametoindex(name.UTF8String):0;
 BOOL ready=index&&([target isEqual:@"vpn"]?[identity[@"vpnReady"] boolValue]:IHKernelRoutesMatch(index,NO));
 if(!ready){
  [self closeLiveGate];_lastError=@"正在等待当前出口的地址、DNS和路由就绪，热点保持连接。";return;
 }
 BOOL ipv6=([@[@"wifi",@"cellular"] containsObject:target?:@""]||([target isEqual:@"vpn"]&&[_store.config[@"vpnIPv6"] boolValue]&&[binding[@"ipv6addresses"] count]&&IHVPNIdentityMatches(binding)))&&IHKernelRoutesMatch(index,YES);
 if(ipv6&&!_nat66SourceCache)_nat66SourceCache=[NSMutableDictionary new];
 NSString *natAddress=ipv6?IHNAT66CachedSourceAddress(_nat66SourceCache,name,_network.ipv6SourceGeneration,IHMonotonicTime()):nil;
 ipv6=ipv6&&natAddress.length>0;
 // 关闭IPv6或路由暂缺时保留仍有效的选址；恢复时不因空值重复创建代次。
 if(!ipv6&&IHNAT66AddressAssigned(name,_liveNAT66Address))natAddress=_liveNAT66Address;
 BOOL natAddressChanged=![_liveNAT66Address?:@"" isEqual:natAddress?:@""];
 BOOL changed=![_liveUpstream isEqual:name]||_liveInterfaceIndex!=index||!_liveNonce.length;
 BOOL bindingChanged=![_liveBinding?:@{} isEqual:binding?:@{}];
 if(changed||bindingChanged||natAddressChanged||_liveIPv6Ready!=ipv6){
  [self closeLiveGate];
  // 原生回调按代次重建NAT；源地址轮换也必须换代，不能只修改状态文件。
  if(changed||natAddressChanged||_liveIPv6Ready!=ipv6){_liveNonce=NSUUID.UUID.UUIDString;_liveChangedAt=IHMonotonicTime();_sharingFailed=NO;}
  _liveUpstream=name;_liveInterfaceIndex=index;_liveBinding=binding;_selectedSource=target;_selectedIdentity=identity;
  _liveIPv6Ready=ipv6;
  _liveNAT66Address=natAddress;
  if(!_liveIPv6Prefix){struct in6_addr prefix={0};arc4random_buf(prefix.s6_addr,6);prefix.s6_addr[0]=0xfd;char text[INET6_ADDRSTRLEN];if(!inet_ntop(AF_INET6,&prefix,text,sizeof(text))){_sharingFailed=YES;_lastError=@"无法生成无线会话IPv6前缀。";return;}_liveIPv6Prefix=[@(text) stringByAppendingString:@"/64"];}
  _liveGateOpen=NO;_liveReadySince=0;
  if(![self writeSharingRuntimeEnabled:YES error:nil]){_sharingFailed=YES;_lastError=@"无法发布本轮出口，转发保持暂停。";return;}
  [self announce];
 }
 if(_sharingFailed)return;
 NSDictionary *capabilities=IHNativeReadJSON(IHSharingHookStatePath);
 if(![capabilities[@"liveSwitchReady"] isEqual:@YES]||![capabilities[@"sourcePolicyBuild"] isEqual:@(IHSourcePolicyBuild)]){
  [self closeLiveGate];_sharingFailed=YES;_lastError=@"保持热点的具名出口切换模块尚未就绪。";return;
 }
 if(!radio){
  if(!_liveStartPending){
   NSError *error=nil;_liveStartPending=YES;_liveStartRetried=NO;_liveStartAt=IHMonotonicTime();
   if(![_network setHotspot:YES error:&error]){_liveStartPending=NO;_sharingFailed=YES;_lastError=error.localizedDescription;}
  }else if(!_liveStartRetried&&IHMonotonicTime()-_liveStartAt>=1&&
           (IHSharingIsStopped(raw)||IHSharingIsEmptyWithoutKernelInterfaces(raw))){
   // 仅冷启动可补发；已有AP或网桥时绝不关闭无线口来重试。
   _liveStartRetried=YES;[_network setHotspot:YES error:nil];
  }
  if(_liveStartPending&&IHMonotonicTime()-_liveStartAt>=IHHotspotTransitionTimeout){
   [self closeLiveGate];_sharingFailed=YES;_lastError=@"无线热点未在启动期限内就绪。";
  }
  return;
 }
 _liveWasOn=YES;_liveStartPending=NO;
 NSArray *bridges=IHLiveBridgeInventory();
 if(_liveGateOpen&&_liveBridges.count&&![_liveBridges isEqual:bridges]){
  [self closeLiveGate];_sharingFailed=YES;_lastError=@"共享网桥身份已变化，转发保持暂停。";return;
 }
 NSDictionary *policy=IHNativeReadJSON(IHSourceRuntimePath),*ack=IHNativeReadJSON(IHLiveSharingStatePath);
 if(ipv6)for(NSDictionary *bridge in bridges){
  NSString *gateway=IHLiveIPv6Gateway(IHLiveIPv6Prefix(policy,bridge[@"natSource"]));
  if(!gateway){[self closeLiveGate];_sharingFailed=YES;_lastError=@"本轮热点IPv6前缀无效。";return;}
  if(!IHHasIPv6Address(bridge[@"name"],gateway)&&!IHNativeIfconfig(@[bridge[@"name"],@"inet6",gateway,@"prefixlen",@"64",@"alias"],NULL)){
   [self closeLiveGate];
   // 冷启动时网桥地址仍可能在发布；沿用现有协调事件等待，不把一次暂态失败永久锁死。
   _sharingFailed=IHMonotonicTime()-_liveChangedAt>=IHHotspotTransitionTimeout;
   _lastError=_sharingFailed?@"无法配置本轮热点IPv6网关。":@"正在等待热点IPv6网桥地址就绪。";return;
  }
 }
 BOOL committed=IHNativeProcess([ack[@"pid"] intValue],"misd")&&IHLiveAcknowledgementMatches(policy,ack,bridges);
 if(!committed){
  [self closeLiveGate];
  if(IHMonotonicTime()-_liveChangedAt>=IHHotspotTransitionTimeout){_sharingFailed=YES;_lastError=@"原生服务尚未确认本轮出口的NAT，热点保留，转发暂停。";}
  return;
 }
 if(!IHVPNStartupSettled(&_liveReadySince,IHMonotonicTime(),ready))return;
 int forwardingLock=IHLiveLockForwarding();
 if(forwardingLock<0){if(errno==EWOULDBLOCK||errno==EAGAIN)return;[self closeLiveGate];_sharingFailed=YES;_lastError=@"无法串行确认本轮转发授权。";return;}
 BOOL newlyOpened=!_liveGateOpen;_liveBridges=bridges;_liveGateOpen=YES;
 if(newlyOpened&&![self writeSharingRuntimeEnabled:YES error:nil]){IHLiveUnlockForwarding(forwardingLock);[self closeLiveGate];_sharingFailed=YES;_lastError=@"无法确认本轮出口授权。";return;}
 BOOL applied=!IHNativeSetForwarding(AF_INET,1)&&!IHNativeSetForwarding(AF_INET6,ipv6?1:0)&&IHKernelForwarding(AF_INET)==1&&IHKernelForwarding(AF_INET6)==(ipv6?1:0);
 IHLiveUnlockForwarding(forwardingLock);
 if(!applied){
  [self closeLiveGate];_sharingFailed=YES;_lastError=@"系统转发状态读回不匹配。";return;
 }
 _lastError=@"";
 if(newlyOpened)[self record:@"liveUpstreamSwitched" details:@{@"source":target,@"upstream":name,@"wirelessPreserved":@YES}];
}
