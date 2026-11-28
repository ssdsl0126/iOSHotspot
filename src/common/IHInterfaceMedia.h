#pragma once
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <net/if.h>
#include <unistd.h>
#include <string.h>

// Darwin公开的媒体状态位；iPhone SDK提供ifmediareq及SIOCGIFMEDIA，但省略if_media.h。
enum { IHMediaStatusValid = 0x00000001, IHMediaStatusActive = 0x00000002 };
static inline BOOL IHInterfaceMediaInactive(const char *name) {
    if(!name||!name[0]||strlen(name)>=IFNAMSIZ)return NO;
    int fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0)return NO;
    struct ifmediareq media={0};strlcpy(media.ifm_name,name,sizeof(media.ifm_name));
    int code=ioctl(fd,SIOCGIFMEDIA,&media);close(fd);
    // 查询失败或驱动没有提供有效媒体状态时，不能把接口当成已停止。
    return !code&&(media.ifm_status&IHMediaStatusValid)&&!(media.ifm_status&IHMediaStatusActive);
}
