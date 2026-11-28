#include <assert.h>
#include <stdio.h>
#include "../src/common/IHVPNMemoryPolicy.h"
#include "../src/common/IHVPNMemoryEvents.h"
int main(void) {
    const uint64_t gib = 1024ULL * 1024ULL * 1024ULL;
    const unsigned capacities[] = {2, 3, 4, 6, 8, 12};
    const int limits[] = {128, 250, 320, 384, 512, 768};
    for (unsigned index = 0; index < sizeof(capacities) / sizeof(capacities[0]); ++index) {
        assert(IHVPNMemoryLimitMB(capacities[index] * gib) == limits[index]);
        assert(IHVPNMemoryLimitMB(capacities[index] * gib - gib / 4) == limits[index]);
    }
    assert(IHVPNMemoryLimitMB(3101016064ULL) == 250);
    assert(IHVPNMemoryLimitMB(3144810496ULL) == 250);
    assert(IHVPNMemoryLimitMB(5918982144ULL) == 384);
    assert(IHVPNMemoryLimitMB(0) == 128);
    IHVPNMemoryLimits original = {50, 1, 50, 1};
    assert(IHVPNMemoryRaiseLimits(&original, 250));
    assert(original.activeMB == 250 && original.inactiveMB == 250);
    assert(original.activeAttributes == 1 && original.inactiveAttributes == 1);
    IHVPNMemoryLimits mixed = {512, 0x41, 50, 0x81};
    assert(IHVPNMemoryRaiseLimits(&mixed, 250));
    assert(mixed.activeMB == 512 && mixed.inactiveMB == 250);
    assert(mixed.activeAttributes == 0x41 && mixed.inactiveAttributes == 0x81);
    IHVPNMemoryLimits unlimited = {-1, 1, 0, 1};
    assert(!IHVPNMemoryRaiseLimits(&unlimited, 384));
    assert(unlimited.activeMB == -1 && unlimited.inactiveMB == 0);
    assert(!IHVPNMemoryRaiseLimits(&original, 250));
    uint64_t event = IHVPNMemoryEventState(98765, 768, true);
    assert(IHVPNMemoryEventMatches(event));
    assert(event >> 32 == 98765 && ((event >> 1) & 0x7ff) == 768);
    assert(!IHVPNMemoryEventMatches(IHVPNMemoryEventState(98765, 768, false)));
    assert(!IHVPNMemoryEventMatches(event ^ (1ULL << 12)));
    puts("VPN memory policy checks passed");
    return 0;
}
