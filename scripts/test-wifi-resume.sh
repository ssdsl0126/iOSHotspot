#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
mkdir -p build/wifi-resume-tests
xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Wno-unused-parameter -framework Foundation tests/wifi_resume_operation_tests.m -o build/wifi-resume-tests/operation-tests
build/wifi-resume-tests/operation-tests
xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Wno-unused-parameter -framework Foundation tests/wifi_interaction_tests.m -o build/wifi-resume-tests/interaction-tests
build/wifi-resume-tests/interaction-tests
