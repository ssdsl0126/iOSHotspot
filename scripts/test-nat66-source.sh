#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
mkdir -p build/nat66-source-tests
xcrun clang -DIPHONEOS_ARM64 -fblocks -c third_party/libroot/src/dyn.c -o build/nat66-source-tests/libroot.o
flags=(-Ithird_party/libroot/src build/nat66-source-tests/libroot.o -fobjc-arc -fblocks -DPRIVATE=1 -Wno-unused-function -Wno-unused-parameter -Wno-nullability-completeness -framework Foundation -framework SystemConfiguration)
xcrun clang $flags tests/nat66_source_tests.m -o build/nat66-source-tests/source-tests
build/nat66-source-tests/source-tests
xcrun clang $flags tests/nat66_source_event_tests.m -o build/nat66-source-tests/event-tests
build/nat66-source-tests/event-tests
xcrun clang $flags tests/nat66_rule_tests.m src/tweak/WiFiPrefix.m -o build/nat66-source-tests/rule-tests
build/nat66-source-tests/rule-tests
xcrun clang $flags tests/live_sharing_tests.m -o build/nat66-source-tests/live-sharing-tests
build/nat66-source-tests/live-sharing-tests
xcrun clang $flags tests/unified_sharing_service_tests.m src/daemon/IHVPNConnector.m src/daemon/IHStore.m src/daemon/IHClients.m src/common/IHProtocol.m -o build/nat66-source-tests/service-tests
build/nat66-source-tests/service-tests
