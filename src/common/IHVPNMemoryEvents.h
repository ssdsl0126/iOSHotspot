#pragma once
#include <stdint.h>
#include <stdbool.h>
#ifndef IH_BUILD_VERSION
#define IH_BUILD_VERSION "development"
#endif

#define IHVPNMemoryEventName "user.uid.0.com.newbie.ioshotspot.vpn-memory"
#define IHVPNMemoryCounterName "user.uid.0.com.newbie.ioshotspot.vpn-memory-counter"

static inline uint32_t IHVPNMemoryBuildToken(void) {
    uint32_t value = 2166136261u;
    for (const char *cursor = IH_BUILD_VERSION; *cursor; ++cursor) value = (value ^ (uint8_t)*cursor) * 16777619u;
    return value & 0xfffffu;
}
static inline uint64_t IHVPNMemoryEventState(uint32_t pid, uint32_t limitMB, bool installed) {
    return ((uint64_t)pid << 32) | ((uint64_t)IHVPNMemoryBuildToken() << 12) | ((uint64_t)(limitMB & 0x7ffu) << 1) | installed;
}
static inline bool IHVPNMemoryEventMatches(uint64_t state) {
    return ((state >> 12) & 0xfffffu) == IHVPNMemoryBuildToken() && (state & 1);
}
