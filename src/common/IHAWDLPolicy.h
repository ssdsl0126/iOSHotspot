#pragma once
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <notify.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <string.h>

#ifndef IH_AWDL_POLICY_TESTING
#import "IHPaths.h"
#else
// 测试只替换操作系统身份与时钟边界；文件检查和原子替换仍走真实文件系统。
extern NSString *IHAWDLTestRuntimeDirectory(void);
extern NSTimeInterval IHAWDLTestNow(void);
extern NSTimeInterval IHAWDLTestBootTime(void);
extern uid_t IHAWDLTestRootUID(void);
extern uid_t IHAWDLTestMDNSUID(void);
extern pid_t IHAWDLTestDaemonPID(void);
extern BOOL IHAWDLTestProcessMatches(pid_t pid,const char *name);
extern void IHAWDLTestNotify(void);
#define IHRuntimeDirectory IHAWDLTestRuntimeDirectory()
#ifndef IH_BUILD_VERSION
#define IH_BUILD_VERSION "test"
#endif
#endif

// 这些公开文件仅承载租约与聚合状态，不能写入DNS记录、网络身份或凭据。
#define IHAWDLPolicyPath [IHRuntimeDirectory stringByAppendingPathComponent:@"awdl-policy.json"]
#define IHAWDLStateDirectory [IHRuntimeDirectory stringByAppendingPathComponent:@"bonjour"]
#define IHAWDLStatePath [IHAWDLStateDirectory stringByAppendingPathComponent:@"state.json"]
static const char *IHAWDLPolicyNotification="com.newbie.ioshotspot.awdl-policy";

static inline NSTimeInterval IHAWDLPolicyNow(void){
#ifdef IH_AWDL_POLICY_TESTING
 return IHAWDLTestNow();
#else
 return NSDate.date.timeIntervalSince1970;
#endif
}
static inline NSTimeInterval IHAWDLPolicyBootTime(void){
#ifdef IH_AWDL_POLICY_TESTING
 return IHAWDLTestBootTime();
#else
 struct timeval boot={0};size_t length=sizeof(boot);int mib[]={CTL_KERN,KERN_BOOTTIME};
 return sysctl(mib,2,&boot,&length,NULL,0)==0?(NSTimeInterval)boot.tv_sec+(double)boot.tv_usec/1000000.0:INFINITY;
#endif
}
static inline uid_t IHAWDLPolicyRootUID(void){
#ifdef IH_AWDL_POLICY_TESTING
 return IHAWDLTestRootUID();
#else
 return 0;
#endif
}
static inline uid_t IHAWDLPolicyMDNSUID(void){
#ifdef IH_AWDL_POLICY_TESTING
 return IHAWDLTestMDNSUID();
#else
 struct passwd storage,*found=NULL;char buffer[16384];
 return getpwnam_r("_mdnsresponder",&storage,buffer,sizeof(buffer),&found)==0&&found?found->pw_uid:(uid_t)-1;
#endif
}
static inline pid_t IHAWDLPolicyDaemonPID(void){
#ifdef IH_AWDL_POLICY_TESTING
 return IHAWDLTestDaemonPID();
#else
 return getpid();
#endif
}
static inline BOOL IHAWDLPolicyAliveResult(int result,int error){
 // mDNSResponder不能向root后台发信号；EPERM仍代表PID存在，随后必须再核对进程名。
 return result==0||error==EPERM;
}
static inline BOOL IHAWDLPolicyProcessMatches(pid_t pid,const char *expected){
#ifdef IH_AWDL_POLICY_TESTING
 return IHAWDLTestProcessMatches(pid,expected);
#else
 int(*processName)(int,void*,uint32_t)=dlsym(RTLD_DEFAULT,"proc_name");char name[64]={0};
 if(pid<=1||!processName)return NO;errno=0;int result=kill(pid,0),code=errno;
 return IHAWDLPolicyAliveResult(result,code)&&processName(pid,name,sizeof(name))>0&&!strcmp(name,expected);
#endif
}
static inline BOOL IHAWDLPolicyFail(NSError **error,int code,NSString *message){
 if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:code?:EIO userInfo:@{NSLocalizedDescriptionKey:message}];
 return NO;
}
static inline BOOL IHAWDLPolicyBoolean(id value){
 return [value isKindOfClass:NSNumber.class]&&isfinite([value doubleValue])&&([value doubleValue]==0||[value doubleValue]==1);
}
static inline BOOL IHAWDLPolicyPID(id value){
 return [value isKindOfClass:NSNumber.class]&&isfinite([value doubleValue])&&[value doubleValue]>1&&[value doubleValue]<=INT_MAX&&floor([value doubleValue])==[value doubleValue];
}
static inline BOOL IHAWDLPolicyGeneration(id value){
 return [value isKindOfClass:NSString.class]&&[value length]==36&&[[NSUUID alloc]initWithUUIDString:value]!=nil;
}
static inline BOOL IHAWDLPolicyMetadata(struct stat *info,uid_t owner,size_t maximum){
 NSTimeInterval boot=IHAWDLPolicyBootTime();
 return owner!=(uid_t)-1&&S_ISREG(info->st_mode)&&info->st_uid==owner&&(info->st_mode&07777)==0644&&info->st_nlink==1&&info->st_size>=2&&(uint64_t)info->st_size<=maximum&&isfinite(boot)&&
  ((NSTimeInterval)info->st_mtimespec.tv_sec+(double)info->st_mtimespec.tv_nsec/1000000000.0)>=boot;
}
static inline NSDictionary *IHAWDLReadPublicJSON(NSString *path,uid_t owner,size_t maximum){
 for(unsigned attempt=0;attempt<4;attempt++){
  struct stat before={0};if(lstat(path.fileSystemRepresentation,&before)||!IHAWDLPolicyMetadata(&before,owner,maximum))return nil;
  int fd=open(path.fileSystemRepresentation,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)return nil;
  struct stat info={0};BOOL valid=fstat(fd,&info)==0&&IHAWDLPolicyMetadata(&info,owner,maximum)&&info.st_dev==before.st_dev&&info.st_ino==before.st_ino;
  if(!valid){BOOL replaced=info.st_nlink==0||info.st_dev!=before.st_dev||info.st_ino!=before.st_ino;close(fd);if(replaced&&attempt<3)continue;return nil;}
  NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)info.st_size];size_t offset=0;
  while(offset<data.length){ssize_t count=read(fd,(char*)data.mutableBytes+offset,data.length-offset);if(count<0&&errno==EINTR)continue;if(count<=0){close(fd);return nil;}offset+=(size_t)count;}
  // 文件若被原地写入或追加，拒绝混合读数；发布者必须原子替换。
  struct stat after={0};valid=fstat(fd,&after)==0&&IHAWDLPolicyMetadata(&after,owner,maximum)&&after.st_size==info.st_size&&after.st_mtimespec.tv_sec==info.st_mtimespec.tv_sec&&after.st_mtimespec.tv_nsec==info.st_mtimespec.tv_nsec;close(fd);
  if(!valid){if(attempt<3)continue;return nil;}
  id value=[NSJSONSerialization JSONObjectWithData:data options:0 error:nil];return [value isKindOfClass:NSDictionary.class]?value:nil;
 }
 return nil;
}
static inline NSDictionary *IHAWDLReadPolicy(void){
 NSDictionary *value=IHAWDLReadPublicJSON(IHAWDLPolicyPath,IHAWDLPolicyRootUID(),4096);
 if(value.count!=5||![value[@"version"] isKindOfClass:NSNumber.class]||[value[@"version"] doubleValue]!=1||
    !IHAWDLPolicyPID(value[@"daemonPID"])||!IHAWDLPolicyBoolean(value[@"protectWanted"])||!IHAWDLPolicyGeneration(value[@"generation"])||
    ![value[@"leaseUntil"] isKindOfClass:NSNumber.class])return nil;
 NSTimeInterval now=IHAWDLPolicyNow(),lease=[value[@"leaseUntil"] doubleValue];
 if(!isfinite(now)||!isfinite(lease)||lease<=now||lease>now+15||!IHAWDLPolicyProcessMatches([value[@"daemonPID"] intValue],"ioshotspotd"))return nil;
 return value;
}
static inline NSDictionary *IHAWDLReadState(void){
 NSDictionary *value=IHAWDLReadPublicJSON(IHAWDLStatePath,IHAWDLPolicyMDNSUID(),16384);
 if(![value[@"packageVersion"] isEqual:@(IH_BUILD_VERSION)]||!IHAWDLPolicyPID(value[@"pid"])||!IHAWDLPolicyProcessMatches([value[@"pid"] intValue],"mDNSResponder"))return nil;
 for(NSString *field in @[@"installed",@"protectWanted",@"protectApplied",@"ready"])if(!IHAWDLPolicyBoolean(value[field]))return nil;
 id generation=value[@"generation"];if(![generation isEqual:@""]&&!IHAWDLPolicyGeneration(generation))return nil;
 return value;
}
static inline BOOL IHAWDLPublishPolicy(BOOL wanted,NSError **error){
 if(geteuid()!=IHAWDLPolicyRootUID())return IHAWDLPolicyFail(error,EPERM,@"只有root后台可以发布AWDL保护租约。");
 pid_t pid=IHAWDLPolicyDaemonPID();if(!IHAWDLPolicyProcessMatches(pid,"ioshotspotd"))return IHAWDLPolicyFail(error,ESRCH,@"AWDL租约发布进程身份无效。");
 static NSObject *lock;static dispatch_once_t once;dispatch_once(&once,^{lock=[NSObject new];});
 @synchronized(lock){
  static NSDictionary *last;static NSTimeInterval writtenAt;static ino_t inode;static dev_t device;
  NSTimeInterval now=IHAWDLPolicyNow();if(!isfinite(now))return IHAWDLPolicyFail(error,EINVAL,@"无法读取AWDL租约时钟。");
  BOOL same=last&&[last[@"daemonPID"] intValue]==pid&&[last[@"protectWanted"] boolValue]==wanted;
  struct stat info={0};BOOL intact=lstat(IHAWDLPolicyPath.fileSystemRepresentation,&info)==0&&IHAWDLPolicyMetadata(&info,IHAWDLPolicyRootUID(),4096)&&info.st_ino==inode&&info.st_dev==device;
  if(same&&intact&&now>=writtenAt&&now-writtenAt<2&&[last[@"leaseUntil"] doubleValue]>now)return YES;
  NSString *generation=same?last[@"generation"]:NSUUID.UUID.UUIDString;
  NSDictionary *value=@{@"version":@1,@"daemonPID":@(pid),@"protectWanted":@(wanted),@"generation":generation,@"leaseUntil":@(now+12)};
  NSData *data=[NSJSONSerialization dataWithJSONObject:value options:0 error:error];if(!data||data.length>4096)return NO;
  NSString *temporary=[IHAWDLPolicyPath stringByAppendingFormat:@".%d.%@.tmp",getpid(),NSUUID.UUID.UUIDString];
  int fd=open(temporary.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return IHAWDLPolicyFail(error,errno,@"无法创建AWDL租约临时文件。");
  size_t offset=0;BOOL okay=YES;int code=0;
  while(offset<data.length){ssize_t count=write(fd,(const char*)data.bytes+offset,data.length-offset);if(count<0&&errno==EINTR)continue;if(count<=0){okay=NO;code=errno;break;}offset+=(size_t)count;}
  if(fchmod(fd,0644)){okay=NO;code=errno;}if(close(fd)&&okay){okay=NO;code=errno;}
  if(okay&&rename(temporary.fileSystemRepresentation,IHAWDLPolicyPath.fileSystemRepresentation)){okay=NO;code=errno;}
  if(!okay){unlink(temporary.fileSystemRepresentation);return IHAWDLPolicyFail(error,code,@"无法原子发布AWDL保护租约。");}
  last=value;writtenAt=now;
  if(lstat(IHAWDLPolicyPath.fileSystemRepresentation,&info)==0){inode=info.st_ino;device=info.st_dev;}else{inode=0;device=0;}
#ifdef IH_AWDL_POLICY_TESTING
  IHAWDLTestNotify();
#else
  notify_post(IHAWDLPolicyNotification);
#endif
  return YES;
 }
}
