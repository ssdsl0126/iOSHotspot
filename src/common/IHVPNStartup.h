#pragma once
#import <Foundation/Foundation.h>

// 配置发布需要连续稳定一小段时间；任何一次失配都会重新计时。
static inline BOOL IHVPNStartupSettled(double *since,double now,BOOL ready) {
 if(!ready){*since=0;return NO;}
 if(*since<=0)*since=now;
 return now-*since>=0.3;
}
