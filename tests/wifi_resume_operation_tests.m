#import "../src/common/IHWiFiResumeOperation.h"
#import "../src/common/IHWiFiResume.h"
static int checks,opened,closed,scans,associations,scanBusy,associationBusy,openError,scanBusyCode;
static BOOL linkReady,contextReady;
static BOOL associated;
static int Open(void **handle){if(openError)return openError;*handle=(void *)(uintptr_t)(++opened);return 0;}
static int Bind(void *handle,CFStringRef name){return CFEqual(name,CFSTR("en0"))?0:EINVAL;}
static int Close(void *handle){closed++;return 0;}
static int Scan(void *handle,CFDictionaryRef options){scans++;return scans<=scanBusy?scanBusyCode:0;}
static int Associate(void *handle,CFDictionaryRef parameters,CFStringRef password){associations++;if(associations<=associationBusy)return EBUSY;if(associationBusy>=0)linkReady=YES;return 0;}
static void Check(BOOL value,const char *message){if(!value){fprintf(stderr,"FAIL %s\n",message);exit(1);}checks++;}
static void Reset(void){opened=closed=scans=associations=scanBusy=associationBusy=openError=0;scanBusyCode=EBUSY;linkReady=associated=NO;contextReady=YES;}
static IHWiFiResumeOperation *Operation(dispatch_queue_t queue){
    IHWiFiResumeDriver driver={Open,Bind,Close,Scan,Associate};
    IHWiFiResumeOperation *operation=[[IHWiFiResumeOperation alloc]initWithQueue:queue driver:driver parameters:@{@"SSID":@"test"} password:@"test" scanOptions:@{@"SCAN_NUM_SCANS":@1}];
    operation.timeout=.18;operation.scanDelay=.025;operation.retryInterval=.012;operation.monitorInterval=.008;
    operation.context=^{return contextReady;};operation.connected=^{return linkReady;};operation.linkActive=^{return associated;};return operation;
}
static NSString *Run(IHWiFiResumeOperation *operation,dispatch_queue_t queue,void(^started)(void)){
    dispatch_semaphore_t finished=dispatch_semaphore_create(0);__block NSString *phase;__block int completions=0;
    operation.changed=^(NSString *value,int result,int scanResult,BOOL scan,BOOL attempt){phase=value;};
    operation.completed=^{completions++;dispatch_semaphore_signal(finished);};
    dispatch_async(queue,^{[operation start];if(started)started();});
    Check(dispatch_semaphore_wait(finished,dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC))==0,"操作在期限内结束，不阻塞恢复队列");
    dispatch_sync(queue,^{});Check(completions==1&&operation.finished,"每轮只完成一次");
    return phase;
}
int main(void){@autoreleasepool{
    NSDictionary *runtime=@{@"enabled":@YES,@"sourceMode":@"auto",@"liveRadioRequested":@YES};
    Check(IHWiFiResumeContextAllowed(runtime,YES),"USB共享桥有效时允许恢复，不依赖无线AP是否休眠");
    Check(!IHWiFiResumeContextAllowed(runtime,NO),"没有系统共享桥时拒绝恢复");
    Check(!IHWiFiResumeContextAllowed(@{@"enabled":@YES,@"sourceMode":@"auto",@"liveRadioRequested":@NO},YES),"关闭共享后拒绝迟到恢复");
    Check(!IHWiFiResumeContextAllowed(@{@"enabled":@NO,@"sourceMode":@"auto",@"liveRadioRequested":@YES},YES),"停用插件后拒绝恢复");
    Check(!IHWiFiResumeContextAllowed(@{@"enabled":@YES,@"sourceMode":@"cellular",@"liveRadioRequested":@YES},YES),"固定蜂窝来源不改变Wi-Fi");
    dispatch_queue_t queue=dispatch_queue_create("wifi-resume-tests",DISPATCH_QUEUE_SERIAL);
    Reset();associationBusy=-1;
    IHWiFiResumeOperation *operation=Operation(queue);double began=IHMonotonicTime();
    Check([Run(operation,queue,nil) isEqual:@"timedOut"],"扫描没有完成通知且关联没有形成链路时超时退出");
    Check(IHMonotonicTime()-began<1,"丢失完成事件不会无限等待");Check(scans==1&&associations==1,"仅提交异步扫描和关联请求");Check(opened==2&&closed==2,"超时释放全部自有句柄");
    Reset();operation=Operation(queue);
    Check([Run(operation,queue,nil) isEqual:@"connected"],"上一轮超时后下一轮仍可成功恢复");Check(closed==opened&&associations==1,"成功后释放句柄，不重复关联");
    Reset();scanBusy=2;associationBusy=2;operation=Operation(queue);
    Check([Run(operation,queue,nil) isEqual:@"connected"],"扫描和关联忙碌时分别有界重试");Check(scans==3&&associations==3,"只重试实际返回忙碌的请求");Check(closed==2,"重试复用本轮句柄并最终释放");
    Reset();scanBusy=100;operation=Operation(queue);
    Check([Run(operation,queue,nil) isEqual:@"timedOut"],"持续扫描忙碌在总期限内等待原生连接后超时");Check(scans==5&&associations==0&&closed==1,"扫描重试不超过五次且不会盲目关联");
    Reset();associationBusy=100;operation=Operation(queue);
    Check([Run(operation,queue,nil) isEqual:@"timedOut"],"持续关联忙碌仍受总期限约束");Check(associations==5&&closed==2,"关联重试不超过五次");
    Reset();scanBusy=1;scanBusyCode=EDEADLK;operation=Operation(queue);
    Check([Run(operation,queue,nil) isEqual:@"connected"],"驱动临时错误11不会过早结束恢复");Check(scans==2&&associations==1,"错误11仅有界重试扫描");
    Reset();scanBusy=100;operation=Operation(queue);
    Check([Run(operation,queue,^{dispatch_after(dispatch_time(DISPATCH_TIME_NOW,90*NSEC_PER_MSEC),queue,^{linkReady=YES;});}) isEqual:@"connected"],"驱动重试耗尽后仍能确认系统自己完成的连接");Check(scans==5&&associations==0,"等待原生完成时不再追加请求");
    Reset();scanBusy=100;scanBusyCode=-528350142;operation=Operation(queue);
    Check([Run(operation,queue,^{dispatch_after(dispatch_time(DISPATCH_TIME_NOW,60*NSEC_PER_MSEC),queue,^{linkReady=YES;});}) isEqual:@"connected"],"驱动拒绝扫描后仍确认原生自动加入取得的地址");Check(scans==1&&associations==0&&closed==1,"扫描拒绝后不盲目追加关联");
    Reset();associated=YES;operation=Operation(queue);
    Check([Run(operation,queue,^{dispatch_after(dispatch_time(DISPATCH_TIME_NOW,50*NSEC_PER_MSEC),queue,^{linkReady=YES;});}) isEqual:@"connected"],"原生已经关联时等待地址发布");Check(!scans&&!associations&&!opened,"已关联但尚无地址时不争抢驱动");
    Reset();operation=Operation(queue);
    Check([Run(operation,queue,^{dispatch_after(dispatch_time(DISPATCH_TIME_NOW,10*NSEC_PER_MSEC),queue,^{associated=YES;});dispatch_after(dispatch_time(DISPATCH_TIME_NOW,60*NSEC_PER_MSEC),queue,^{linkReady=YES;});}) isEqual:@"connected"],"扫描后原生先关联时取消额外关联提交");Check(scans==1&&associations==0&&closed==1,"原生先完成关联时只释放本轮扫描句柄");
    Reset();operation=Operation(queue);
    Check([Run(operation,queue,^{[operation cancel];}) isEqual:@"cancelled"],"扫描调度期间取消立即完成");
    [NSThread sleepForTimeInterval:.06];dispatch_sync(queue,^{});Check(scans==1&&associations==0&&closed==1,"取消后迟到任务不再提交关联");
    Reset();associationBusy=-1;operation=Operation(queue);
    Check([Run(operation,queue,^{dispatch_after(dispatch_time(DISPATCH_TIME_NOW,50*NSEC_PER_MSEC),queue,^{contextReady=NO;});}) isEqual:@"cancelled"],"会话失效撤销正在等待的异步关联");Check(closed==2,"上下文撤销释放扫描和关联资源");
    Reset();openError=EIO;operation=Operation(queue);
    Check([Run(operation,queue,nil) isEqual:@"failed"],"驱动打开失败不会报告成功");Check(!scans&&!associations&&!closed,"打开失败不使用无效句柄");
    Reset();linkReady=YES;operation=Operation(queue);
    Check([Run(operation,queue,nil) isEqual:@"connected"],"已恢复的链路不发起额外扫描");Check(!opened&&!scans&&!associations,"已连接时不触发驱动请求");
    printf("%d Wi-Fi resume operation checks passed\n",checks);return 0;
}}
