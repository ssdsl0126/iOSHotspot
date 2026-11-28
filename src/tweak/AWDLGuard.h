#pragma once
#import <Foundation/Foundation.h>

// 只安装具名D2D导出；调用者负责先准备独立状态目录。
BOOL IHAWDLGuardInstall(void (*hook)(void *,void *,void **));
