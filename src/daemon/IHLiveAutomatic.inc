// 自动模式的双栈共享保留同一无线会话，出口通过misd的具名回调切换。
- (BOOL)usesLiveAutomatic {
 return _liveAutomaticMode&&[_store.config[@"source"] isEqual:@"auto"];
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
 BOOL saved=[self writeSharingRuntimeEnabled:[_store.config[@"enabled"] boolValue] error:&error];[self blockAutomaticForwarding];
 if(!saved){
  _automaticStartFailed=YES;_lastError=error.localizedDescription?:@"无法撤回旧出口授权。";
  // 无法可靠撤权时不得保留可能恢复旧转发的会话。
  [_network setHotspot:NO error:nil];
 }
}
- (void)resetLiveAutomatic {
 if(_liveTimer){dispatch_source_cancel(_liveTimer);_liveTimer=nil;}
 _liveStartPending=NO;_liveStartRetried=NO;_liveWasOn=NO;_liveGateOpen=NO;_liveNonce=nil;_liveBridges=nil;_liveBinding=nil;_liveUpstream=nil;_liveInterfaceIndex=0;_liveReadySince=0;
 _liveIPv6Prefix=nil;_liveIPv6Ready=NO;
}
- (void)reconcileLiveAutomatic {
 NSDictionary *raw=_network.snapshot[@"sharing"];
 BOOL radio=IHSharingIsReady(raw),enabled=[_store.config[@"enabled"] boolValue];
 BOOL transport=[_network.snapshot[@"wifiConnected"] boolValue]||[_network.snapshot[@"cellularConnected"] boolValue];
 if(!enabled){if(_liveGateOpen)[self closeLiveGate];[self resetLiveAutomatic];return;}
 if(_liveWasOn&&!radio&&[raw[@"UState"] isEqual:@1022]&&!_liveStartPending)_automaticHotspotRequested=NO;
 if(radio||[raw[@"UState"] isEqual:@1023])_automaticHotspotRequested=YES;
 if(!_automaticHotspotRequested){if(_liveGateOpen)[self closeLiveGate];if(_automaticWaitingForUpstream)_lastError=@"";_automaticWaitingForUpstream=NO;[self resetLiveAutomatic];return;}
 [self ensureLiveTimer];
 NSDictionary *identity=[self automaticDetection];NSString *target=identity[@"source"],*name=nil;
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
  _automaticWaitingForUpstream=YES;
  _lastError=@"正在等待上游 Wi-Fi 或蜂窝网络恢复，热点保持连接。";return;
 }
 _automaticWaitingForUpstream=NO;
 unsigned index=name.length?if_nametoindex(name.UTF8String):0;
 BOOL ready=index&&([target isEqual:@"vpn"]?[identity[@"vpnReady"] boolValue]:IHKernelRoutesMatch(index,NO));
 if(!ready){
  [self closeLiveGate];_lastError=@"正在等待当前出口的地址、DNS和路由就绪，热点保持连接。";return;
 }
 BOOL ipv6=([@[@"wifi",@"cellular"] containsObject:target?:@""]||([target isEqual:@"vpn"]&&[_store.config[@"vpnIPv6"] boolValue]&&[binding[@"ipv6addresses"] count]&&IH16VPNIdentityMatches(binding,YES)))&&IHKernelRoutesMatch(index,YES);
 BOOL changed=![_liveUpstream isEqual:name]||_liveInterfaceIndex!=index||!_liveNonce.length;
 BOOL bindingChanged=![_liveBinding?:@{} isEqual:binding?:@{}];
 if(changed||bindingChanged||_liveIPv6Ready!=ipv6){
  [self closeLiveGate];
  if(changed){_liveNonce=NSUUID.UUID.UUIDString;_liveChangedAt=IHMonotonicTime();_automaticStartFailed=NO;}
  _liveUpstream=name;_liveInterfaceIndex=index;_liveBinding=binding;_vpnBinding=binding.count?binding:nil;_automaticSource=target;_automaticIdentity=identity;
  _liveIPv6Ready=ipv6;
  if(!_liveIPv6Prefix){struct in6_addr prefix={0};arc4random_buf(prefix.s6_addr,6);prefix.s6_addr[0]=0xfd;char text[INET6_ADDRSTRLEN];if(!inet_ntop(AF_INET6,&prefix,text,sizeof(text))){_automaticStartFailed=YES;_lastError=@"无法生成无线会话IPv6前缀。";return;}_liveIPv6Prefix=[@(text) stringByAppendingString:@"/64"];}
  _liveGateOpen=NO;_liveReadySince=0;
  if(![self writeSharingRuntimeEnabled:YES error:nil]){_automaticStartFailed=YES;_lastError=@"无法发布本轮出口，转发保持暂停。";return;}
  [self announce];
 }
 if(_automaticStartFailed)return;
 NSDictionary *capabilities=IHNativeReadJSON(IH16MisdState);
 if(![capabilities[@"liveSwitchReady"] isEqual:@YES]||![capabilities[@"sourcePolicyBuild"] isEqual:@(IHSourcePolicyBuild)]){
  [self closeLiveGate];_automaticStartFailed=YES;_lastError=@"保持热点的具名出口切换模块尚未就绪。";return;
 }
 if(!radio){
  if(!_liveStartPending){
   NSError *error=nil;_liveStartPending=YES;_liveStartRetried=NO;_liveStartAt=IHMonotonicTime();
   if(![_network setHotspot:YES error:&error]){_liveStartPending=NO;_automaticStartFailed=YES;_lastError=error.localizedDescription;}
  }else if(!_liveStartRetried&&IHMonotonicTime()-_liveStartAt>=1&&
           (IHSharingIsStopped(raw)||IHSharingIsEmptyWithoutKernelInterfaces(raw))){
   // 仅冷启动可补发；已有AP或网桥时绝不关闭无线口来重试。
   _liveStartRetried=YES;[_network setHotspot:YES error:nil];
  }
  if(_liveStartPending&&IHMonotonicTime()-_liveStartAt>=IHHotspotTransitionTimeout){
   [self closeLiveGate];_automaticStartFailed=YES;_lastError=@"无线热点未在启动期限内就绪。";
  }
  return;
 }
 _liveWasOn=YES;_liveStartPending=NO;
 NSArray *bridges=IHLiveBridgeInventory();
 if(_liveGateOpen&&_liveBridges.count&&![_liveBridges isEqual:bridges]){
  [self closeLiveGate];_automaticStartFailed=YES;_lastError=@"共享网桥身份已变化，转发保持暂停。";return;
 }
 NSDictionary *policy=IHNativeReadJSON(IHSourceRuntimePath),*ack=IHNativeReadJSON(IHLiveSharingStatePath);
 if(ipv6)for(NSDictionary *bridge in bridges){
  NSString *gateway=IHLiveIPv6Gateway(IHLiveIPv6Prefix(policy,bridge[@"natSource"]));
  if(!gateway||(!IH16HasIPv6Address(bridge[@"name"],gateway)&&!IHNativeIfconfig(@[bridge[@"name"],@"inet6",gateway,@"prefixlen",@"64",@"alias"],NULL))){[self closeLiveGate];_automaticStartFailed=YES;_lastError=@"无法配置本轮热点IPv6网关。";return;}
 }
 BOOL committed=IHNativeProcess([ack[@"pid"] intValue],"misd")&&IHLiveAcknowledgementMatches(policy,ack,bridges);
 if(!committed){
  [self closeLiveGate];
  if(IHMonotonicTime()-_liveChangedAt>=IHHotspotTransitionTimeout){_automaticStartFailed=YES;_lastError=@"原生服务尚未确认本轮出口的NAT，热点保留，转发暂停。";}
  return;
 }
 if(!IHVPNStartupSettled(&_liveReadySince,IHMonotonicTime(),ready))return;
 int forwardingLock=IHLiveLockForwarding();
 if(forwardingLock<0){if(errno==EWOULDBLOCK||errno==EAGAIN)return;[self closeLiveGate];_automaticStartFailed=YES;_lastError=@"无法串行确认本轮转发授权。";return;}
 BOOL newlyOpened=!_liveGateOpen;_liveBridges=bridges;_liveGateOpen=YES;
 if(newlyOpened&&![self writeSharingRuntimeEnabled:YES error:nil]){IHLiveUnlockForwarding(forwardingLock);[self closeLiveGate];_automaticStartFailed=YES;_lastError=@"无法确认本轮出口授权。";return;}
 BOOL applied=!IHNativeSetForwarding(AF_INET,1)&&!IHNativeSetForwarding(AF_INET6,ipv6?1:0)&&IHKernelForwarding(AF_INET)==1&&IHKernelForwarding(AF_INET6)==(ipv6?1:0);
 IHLiveUnlockForwarding(forwardingLock);
 if(!applied){
  [self closeLiveGate];_automaticStartFailed=YES;_lastError=@"系统转发状态读回不匹配。";return;
 }
 _lastError=@"";
 if(newlyOpened)[self record:@"liveUpstreamSwitched" details:@{@"source":target,@"upstream":name,@"wirelessPreserved":@YES}];
}
