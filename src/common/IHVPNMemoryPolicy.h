#pragma once
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    int32_t activeMB;
    uint32_t activeAttributes;
    int32_t inactiveMB;
    uint32_t inactiveAttributes;
} IHVPNMemoryLimits;

static inline unsigned IHVPNMemoryCapacityGB(uint64_t physicalBytes) {
    const uint64_t gib = 1024ULL * 1024ULL * 1024ULL;
    return (unsigned)(physicalBytes / gib + (physicalBytes % gib != 0));
}

static inline int32_t IHVPNMemoryLimitMB(uint64_t physicalBytes) {
    // 按可见物理内存向上归入标称档位，给系统和前台应用保留余量。
    unsigned capacity = IHVPNMemoryCapacityGB(physicalBytes);
    if (capacity <= 2) return 128;
    if (capacity <= 3) return 250;
    if (capacity <= 4) return 320;
    if (capacity <= 6) return 384;
    if (capacity <= 8) return 512;
    return 768;
}

static inline bool IHVPNMemoryRaiseLimits(IHVPNMemoryLimits *limits, int32_t targetMB) {
    bool changed = false;
    // 不降低其他插件或系统已有的更高限额，也不改动 fatal 等属性。
    if (limits->activeMB > 0 && limits->activeMB < targetMB) { limits->activeMB = targetMB; changed = true; }
    if (limits->inactiveMB > 0 && limits->inactiveMB < targetMB) { limits->inactiveMB = targetMB; changed = true; }
    return changed;
}
