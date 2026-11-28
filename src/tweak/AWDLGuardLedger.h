#pragma once
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>

typedef NS_ENUM(NSUInteger,IHAWDLRequestKind){IHAWDLAdvertise,IHAWDLBrowse,IHAWDLResolve};
typedef int (^IHAWDLInvoke)(IHAWDLRequestKind,BOOL,NSData *,NSData *,uint32_t);

// 一个引用对应一次已接纳的Start，避免同步回调中的Stop被事后重新计入。
@interface IHAWDLReference : NSObject
@property(nonatomic) IHAWDLRequestKind kind;
@property(nonatomic,strong) NSData *key,*value;
@property(nonatomic) BOOL desired,active,scheduled;
@property(nonatomic) NSInteger inFlight;
@property(nonatomic) CFRunLoopRef runLoop;
@property(nonatomic,copy) NSString *mode;
@end
@implementation IHAWDLReference
- (void)dealloc {if(_runLoop)CFRelease(_runLoop);}
@end

@interface IHAWDLLedger : NSObject
@property(nonatomic,copy) void (^changed)(void);
- (instancetype)initWithInvoke:(IHAWDLInvoke)invoke;
- (int)start:(IHAWDLRequestKind)kind key:(NSData *)key value:(NSData *)value transport:(uint32_t)transport;
- (int)stop:(IHAWDLRequestKind)kind key:(NSData *)key value:(NSData *)value transport:(uint32_t)transport;
- (void)setProtected:(BOOL)protect;
- (void)retry;
- (NSDictionary *)snapshot;
@end

@implementation IHAWDLLedger {
    NSLock *_lock;
    NSMutableArray<IHAWDLReference *> *_references;
    IHAWDLInvoke _invoke;
    BOOL _protect;
    NSUInteger _starts,_stops,_deferred,_cancelled,_withdrawn,_replayed,_errors,_passThrough,_unknownStops,_nonMainRequests;
    NSString *_lastError;
}
- (instancetype)initWithInvoke:(IHAWDLInvoke)invoke {
    if((self=[super init])){_lock=[NSLock new];_references=[NSMutableArray new];_invoke=[invoke copy];_lastError=@"";}return self;
}
- (BOOL)matches:(IHAWDLReference *)ref kind:(IHAWDLRequestKind)kind key:(NSData *)key value:(NSData *)value {
    return ref.kind==kind&&[ref.key isEqual:key]&&[ref.value isEqual:value];
}
- (void)announce {void(^changed)(void)=self.changed;if(changed)changed();}
- (void)pruneLocked {
    NSIndexSet *dead=[_references indexesOfObjectsPassingTest:^BOOL(IHAWDLReference *ref,NSUInteger index,BOOL *stop){return !ref.desired&&!ref.active&&!ref.inFlight&&!ref.scheduled;}];
    [_references removeObjectsAtIndexes:dead];
}
- (BOOL)needsWorkLocked:(IHAWDLReference *)ref {
    return !ref.inFlight&&((ref.active&&(_protect||!ref.desired))||(!_protect&&ref.desired&&!ref.active));
}
- (void)scheduleLocked:(IHAWDLReference *)ref {
    if(ref.scheduled||![self needsWorkLocked:ref])return;
    ref.scheduled=YES;
    // 回放/撤回排回记录原调用runloop；不把D2D工作放到任意后台线程。
    CFRunLoopRef loop=ref.runLoop;NSString *mode=ref.mode?:NSDefaultRunLoopMode;
    __weak IHAWDLLedger *weak=self;
    CFRunLoopPerformBlock(loop,(__bridge CFStringRef)mode,^{[weak reconcileReference:ref];});
    CFRunLoopWakeUp(loop);
}
- (void)finish:(IHAWDLReference *)ref start:(BOOL)start result:(int)result direct:(BOOL)direct {
    [_lock lock];ref.inFlight=0;
    if(!result){ref.active=start;if(!direct){if(start)_replayed++;else _withdrawn++;}}
    else{
        _errors++;_lastError=[NSString stringWithFormat:@"%@:%d",start?@"start":@"stop",result];
        // 直接调用的失败不伪提交；异步恢复失败仍保留待办供租约定时器重试。
        if(direct){if(start)ref.desired=NO;else ref.desired=YES;}
    }
    if(!result)[self scheduleLocked:ref];
    [self pruneLocked];[_lock unlock];[self announce];
}
- (void)reconcileReference:(IHAWDLReference *)ref {
    [_lock lock];ref.scheduled=NO;
    if(![_references containsObject:ref]||![self needsWorkLocked:ref]){[self pruneLocked];[_lock unlock];[self announce];return;}
    BOOL start=!ref.active;ref.inFlight=start?1:-1;
    [_lock unlock];
    // 绝不跨Original持锁；Original可同步回调到Start/Stop。
    int result=_invoke(ref.kind,start,ref.key,ref.value,2);
    [self finish:ref start:start result:result direct:NO];
}
- (int)start:(IHAWDLRequestKind)kind key:(NSData *)key value:(NSData *)value transport:(uint32_t)transport {
    if(transport!=2){[_lock lock];_passThrough++;[_lock unlock];return _invoke(kind,YES,key,value,transport);}
    IHAWDLReference *ref=[IHAWDLReference new];ref.kind=kind;ref.key=[key copy];ref.value=[value copy];ref.desired=YES;
    ref.runLoop=CFRetain(CFRunLoopGetCurrent());ref.mode=CFBridgingRelease(CFRunLoopCopyCurrentMode(ref.runLoop))?:NSDefaultRunLoopMode;
    [_lock lock];_starts++;if(!NSThread.isMainThread)_nonMainRequests++;[_references addObject:ref];BOOL protect=_protect;
    if(protect)_deferred++;else ref.inFlight=1;[_lock unlock];
    if(protect){[self announce];return 0;}
    int result=_invoke(kind,YES,ref.key,ref.value,transport);
    [self finish:ref start:YES result:result direct:YES];return result;
}
- (int)stop:(IHAWDLRequestKind)kind key:(NSData *)key value:(NSData *)value transport:(uint32_t)transport {
    if(transport!=2){[_lock lock];_passThrough++;[_lock unlock];return _invoke(kind,NO,key,value,transport);}
    [_lock lock];_stops++;IHAWDLReference *chosen=nil;BOOL stopping=NO;
    // 先取消尚未启用的引用；相同记录多次Start/Stop仍保持逐个配对。
    for(IHAWDLReference *ref in _references.reverseObjectEnumerator){
        if(![self matches:ref kind:kind key:key value:value])continue;
        if(ref.inFlight<0)stopping=YES;
        if(ref.desired&&(!ref.active||ref.inFlight>0)){chosen=ref;break;}
        if(ref.desired&&!chosen)chosen=ref;
    }
    if(!chosen){
        if(stopping){[_lock unlock];[self announce];return 0;}
        // 安装前已有的记录不可推测所有权；原样提交取消。
        _unknownStops++;[_lock unlock];int result=_invoke(kind,NO,key,value,transport);[self announce];return result;
    }
    chosen.desired=NO;
    if(!chosen.active||chosen.inFlight){
        // OriginalStart中的同步Stop是本地取消；外层Start成功后会成对撤回。
        _cancelled++;[self pruneLocked];[_lock unlock];[self announce];return 0;
    }
    chosen.inFlight=-1;[_lock unlock];int result=_invoke(kind,NO,chosen.key,chosen.value,transport);
    [self finish:chosen start:NO result:result direct:YES];return result;
}
- (void)setProtected:(BOOL)protect {
    [_lock lock];_protect=protect;
    for(IHAWDLReference *ref in _references)[self scheduleLocked:ref];
    [self pruneLocked];[_lock unlock];[self announce];
}
- (void)retry {
    [_lock lock];for(IHAWDLReference *ref in _references)[self scheduleLocked:ref];[self pruneLocked];[_lock unlock];[self announce];
}
- (NSDictionary *)snapshot {
    [_lock lock];NSUInteger desired=0,active=0,pending=0,inFlight=0,scheduled=0;
    for(IHAWDLReference *ref in _references){desired+=ref.desired;active+=ref.active;pending+=ref.desired&&!ref.active;inFlight+=ref.inFlight!=0;scheduled+=ref.scheduled;}
    BOOL ready=_protect?(active==0&&inFlight==0):(desired==active&&pending==0&&inFlight==0);
    NSDictionary *value=@{@"protectWanted":@(_protect),@"protectApplied":@(_protect&&ready),@"ready":@(ready),@"desired":@(desired),@"active":@(active),@"deferred":@(pending),@"inFlight":@(inFlight),@"scheduled":@(scheduled),@"nonMainRequestCount":@(_nonMainRequests),@"trackedReferences":@(_references.count),@"startCount":@(_starts),@"stopCount":@(_stops),@"deferredCount":@(_deferred),@"cancelledCount":@(_cancelled),@"withdrawnCount":@(_withdrawn),@"replayedCount":@(_replayed),@"errorCount":@(_errors),@"passThroughCount":@(_passThrough),@"untrackedStopCount":@(_unknownStops),@"lastError":_lastError?:@""};
    [_lock unlock];return value;
}
@end
