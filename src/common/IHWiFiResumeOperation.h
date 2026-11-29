#pragma once
#import <Foundation/Foundation.h>
#import "IHTimeouts.h"
#include <errno.h>

typedef struct {
    int (*open)(void **);
    int (*bind)(void *,CFStringRef);
    int (*close)(void *);
    int (*scan)(void *,CFDictionaryRef);
    int (*associate)(void *,CFDictionaryRef,CFStringRef);
} IHWiFiResumeDriver;

// 全部状态仅在指定串行队列中访问；驱动只提交异步请求，不等待扫描或关联事件。
@interface IHWiFiResumeOperation:NSObject
@property(nonatomic,copy) BOOL (^context)(void);
@property(nonatomic,copy) BOOL (^connected)(void);
@property(nonatomic,copy) BOOL (^linkActive)(void);
@property(nonatomic,copy) void (^changed)(NSString *,int,int,BOOL,BOOL);
@property(nonatomic,copy) void (^completed)(void);
@property(nonatomic) double timeout,scanDelay,retryInterval,monitorInterval;
@property(nonatomic,readonly) BOOL finished;
- (instancetype)initWithQueue:(dispatch_queue_t)queue driver:(IHWiFiResumeDriver)driver parameters:(NSDictionary *)parameters password:(NSString *)password scanOptions:(NSDictionary *)scanOptions;
- (void)start;
- (void)cancel;
@end

@implementation IHWiFiResumeOperation {
    dispatch_queue_t _queue;
    IHWiFiResumeDriver _driver;
    NSDictionary *_parameters,*_scanOptions;
    NSString *_password;
    void *_scanHandle,*_associateHandle;
    double _deadline;
    unsigned _scanAttempts,_associateAttempts;
    int _scanResult;
    BOOL _started,_finished;
}
- (instancetype)initWithQueue:(dispatch_queue_t)queue driver:(IHWiFiResumeDriver)driver parameters:(NSDictionary *)parameters password:(NSString *)password scanOptions:(NSDictionary *)scanOptions {
    if((self=[super init])){_queue=queue;_driver=driver;_parameters=[parameters copy];_password=[password copy];_scanOptions=[scanOptions copy];_timeout=8;_scanDelay=.5;_retryInterval=.35;_monitorInterval=.2;}
    return self;
}
- (BOOL)finished{return _finished;}
- (void)publish:(NSString *)phase result:(int)result scan:(BOOL)scan attempt:(BOOL)attempt {
    if(_changed)_changed(phase,result,_scanResult,scan,attempt);
}
- (void)finish:(NSString *)phase result:(int)result {
    if(_finished)return;_finished=YES;
    if(_scanHandle){_driver.close(_scanHandle);_scanHandle=NULL;}
    if(_associateHandle){_driver.close(_associateHandle);_associateHandle=NULL;}
    _parameters=nil;_password=nil;_scanOptions=nil;
    [self publish:phase result:result scan:NO attempt:NO];
    if(_completed)_completed();
}
- (BOOL)validate {
    if(_finished)return NO;
    if(!_context||!_context()){[self finish:@"cancelled" result:ECANCELED];return NO;}
    if(_connected&&_connected()){[self finish:@"connected" result:0];return NO;}
    if(IHMonotonicTime()>=_deadline){[self finish:@"timedOut" result:ETIMEDOUT];return NO;}
    return YES;
}
- (void)later:(double)delay perform:(void(^)(void))action {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(delay*NSEC_PER_SEC)),_queue,^{if(!self->_finished)action();});
}
- (int)openHandle:(void **)handle {
    int result=_driver.open(handle);
    if(!result&&!*handle)result=EIO;
    if(!result)result=_driver.bind(*handle,CFSTR("en0"));
    return result;
}
- (void)monitor {
    if(![self validate])return;
    [self later:_monitorInterval perform:^{[self monitor];}];
}
- (BOOL)retryable:(int)result {return result==EBUSY||result==EAGAIN||result==EDEADLK;}
- (void)associate {
    if(![self validate])return;
    // 原生自动加入可能已关联但尚未取得地址，此时不能再提交第二个关联请求。
    if(_linkActive&&_linkActive()){[self publish:@"waitingForAddress" result:EINPROGRESS scan:NO attempt:NO];return;}
    // 扫描和关联分别拥有句柄，避免扫描完成状态影响新关联请求。
    int result=0;if(!_associateHandle)result=[self openHandle:&_associateHandle];
    if(result){[self finish:@"failed" result:result];return;}
    _associateAttempts++;
    [self publish:@"associating" result:EINPROGRESS scan:NO attempt:YES];
    result=_driver.associate(_associateHandle,(__bridge CFDictionaryRef)_parameters,(__bridge CFStringRef)_password);
    if([self retryable:result]&&_associateAttempts<5){
        [self publish:@"retryingAssociation" result:result scan:NO attempt:NO];
        [self later:_retryInterval perform:^{[self associate];}];return;
    }
    if([self retryable:result]){[self publish:@"waitingForLink" result:EINPROGRESS scan:NO attempt:NO];return;}
    if(result){[self finish:@"failed" result:result];return;}
    // 返回0只表示驱动接受请求；真实链路和地址就绪后才报告成功。
    [self publish:@"waitingForLink" result:EINPROGRESS scan:NO attempt:NO];
    [self validate];
}
- (void)scan {
    if(![self validate])return;
    if(_linkActive&&_linkActive()){[self publish:@"waitingForAddress" result:EINPROGRESS scan:NO attempt:NO];return;}
    int result=0;if(!_scanHandle)result=[self openHandle:&_scanHandle];
    if(result){[self finish:@"failed" result:result];return;}
    _scanAttempts++;[self publish:@"scanning" result:EINPROGRESS scan:YES attempt:NO];
    _scanResult=_driver.scan(_scanHandle,(__bridge CFDictionaryRef)_scanOptions);
    if([self retryable:_scanResult]&&_scanAttempts<5){
        [self publish:@"retryingScan" result:_scanResult scan:NO attempt:NO];
        [self later:_retryInterval perform:^{[self scan];}];return;
    }
    // 系统可能正在完成原生自动加入；停止追加驱动请求，继续在总期限内观察真实链路。
    if([self retryable:_scanResult]){[self publish:@"waitingForLink" result:EINPROGRESS scan:NO attempt:NO];return;}
    // 驱动拒绝本轮扫描时，系统自己的自动加入仍可能在进行；保留错误并观察到总期限。
    if(_scanResult){[self publish:@"waitingForLink" result:EINPROGRESS scan:NO attempt:NO];return;}
    // 给驱动留出扫描调度时间；忙碌时有界重试，绝不进入同步完成等待。
    [self later:_scanDelay perform:^{[self associate];}];
}
- (void)start {
    if(_started||_finished)return;_started=YES;_deadline=IHMonotonicTime()+_timeout;
    if(!_parameters.count||!_scanOptions.count){[self finish:@"failed" result:EINVAL];return;}
    if(![self validate])return;
    [self monitor];[self scan];
}
- (void)cancel {[self finish:@"cancelled" result:ECANCELED];}
@end
