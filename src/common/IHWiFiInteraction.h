#pragma once
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <string.h>

@interface NSObject (IHCarSessionStatusAPI)
- (id)initAndWaitUntilSessionUpdated;
@end
static BOOL IHWiFiNamedMethod(Class cls,NSString *name,unsigned count,const char *returnTypes){
    Method method=cls?class_getInstanceMethod(cls,NSSelectorFromString(name)):NULL;
    if(!method||method_getNumberOfArguments(method)!=count)return NO;
    char *type=method_copyReturnType(method);BOOL valid=type&&strchr(returnTypes,type[0]);free(type);return valid;
}

// 只按真实类和方法签名选择能力，不按系统版本猜测对象布局。
@interface IHWiFiInteraction:NSObject
@property(nonatomic,readonly) BOOL ready;
@property(nonatomic,readonly,copy) NSString *profile;
- (instancetype)initWithMonitorClass:(Class)monitor carSessionClass:(Class)carSession onReady:(void(^)(void))onReady;
- (BOOL)readCarPlay:(BOOL*)carPlay callActive:(BOOL*)callActive;
@end
@implementation IHWiFiInteraction {
    Class _monitorClass;
    SEL _callSelector;
    BOOL _ready,_nativeCarPlay;
    id _carSessionStatus;
    NSString *_profile;
}
- (instancetype)initWithMonitorClass:(Class)monitor carSessionClass:(Class)carSession onReady:(void(^)(void))onReady {
    if(!(self=[super init]))return nil;
    if(!IHWiFiNamedMethod(object_getClass(monitor),@"sharedInstance",2,"@"))return nil;
    NSString *call=IHWiFiNamedMethod(monitor,@"isAnyCallInProgress",2,"Bc")?@"isAnyCallInProgress":@"callInProgress";
    if(!IHWiFiNamedMethod(monitor,call,2,"Bc"))return nil;
    _monitorClass=monitor;_callSelector=NSSelectorFromString(call);
    _nativeCarPlay=IHWiFiNamedMethod(monitor,@"isCarPlay",2,"Bc");
    if(_nativeCarPlay){_profile=@"native-monitor";_ready=YES;return self;}
    if(!IHWiFiNamedMethod(carSession,@"initAndWaitUntilSessionUpdated",2,"@")||
       !IHWiFiNamedMethod(carSession,@"currentSession",2,"@"))return nil;
    _profile=@"car-session-status";
    // 初始化可能等待系统会话发布，不能阻塞wifid或扫描回调；完成前保持原生扫描。
    __weak IHWiFiInteraction *weak=self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{
        IHWiFiInteraction *strong=weak;if(!strong)return;id status=nil;
        @try{status=[[carSession alloc] initAndWaitUntilSessionUpdated];}@catch(NSException *exception){}
        @synchronized(strong){strong->_carSessionStatus=status;strong->_ready=status!=nil;}
        if(onReady)onReady();
    }});
    return self;
}
- (BOOL)ready {@synchronized(self){return _ready;}}
- (NSString*)profile {return _profile;}
- (BOOL)readCarPlay:(BOOL*)carPlay callActive:(BOOL*)callActive {
    id status;@synchronized(self){if(!_ready)return NO;status=_carSessionStatus;}
    @try{
        id monitor=((id(*)(id,SEL))objc_msgSend)((id)_monitorClass,NSSelectorFromString(@"sharedInstance"));if(!monitor)return NO;
        BOOL car=_nativeCarPlay?((BOOL(*)(id,SEL))objc_msgSend)(monitor,NSSelectorFromString(@"isCarPlay")):
            ((id(*)(id,SEL))objc_msgSend)(status,NSSelectorFromString(@"currentSession"))!=nil;
        BOOL call=((BOOL(*)(id,SEL))objc_msgSend)(monitor,_callSelector);
        if(carPlay)*carPlay=car;if(callActive)*callActive=call;return YES;
    }@catch(NSException *exception){return NO;}
}
@end
