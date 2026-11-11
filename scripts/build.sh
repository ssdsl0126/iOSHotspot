#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
VERSION=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' packaging/app-Info.plist)
CONTROL_VERSION=$(awk '/^Version: / { print $2 }' packaging/control)
[[ "$VERSION" == "$CONTROL_VERSION" ]]
mkdir -p build/release
rm -rf build/release/stage
mkdir -p build/release/stage/var/jb/{usr/libexec,Applications/iOSHotspot.app,Library/LaunchDaemons}
SDK="${IH_IOS_SDK:-${THEOS:-$HOME/theos}/sdks/iPhoneOS17.5.sdk}"
if [[ ! -d "$SDK" ]]; then
 SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
fi
for dependency in third_party/libroot/src/dyn.c third_party/qrcodegen/c/qrcodegen.c third_party/theos-headers/ControlCenterUIKit/CCUIToggleModule.h; do
 [[ -f "$dependency" ]] || { print -u2 "依赖未初始化，请先执行 git submodule update --init --recursive"; exit 1; }
done
CC="$(xcrun -f clang)"
SIGNER="${IH_SIGNER:-$(command -v ldid)}"
mkdir -p build/release/libroot
for architecture in arm64 arm64e; do
 "$CC" -DIPHONEOS_ARM64 -isysroot "$SDK" -arch "$architecture" -miphoneos-version-min=15.0 -O2 -fblocks -c third_party/libroot/src/dyn.c -o "build/release/libroot/dyn-$architecture.o"
 xcrun libtool -static -o "build/release/libroot/libroot-$architecture.a" "build/release/libroot/dyn-$architecture.o"
done
xcrun lipo -create build/release/libroot/libroot-arm64.a build/release/libroot/libroot-arm64e.a -output build/release/libroot/libroot_dyn.a
FLAGS=(-Ithird_party/libroot/src build/release/libroot/libroot_dyn.a -Wl,-rpath,@loader_path/../lib -Wl,-rpath,@loader_path/../../usr/lib -Wl,-rpath,@loader_path/../../../usr/lib -Wl,-rpath,@loader_path/../../../../usr/lib -DPRIVATE=1 "-DIH_BUILD_VERSION=\"$VERSION\"" -isysroot "$SDK" -arch arm64 -miphoneos-version-min=15.0 -fobjc-arc -fblocks -O2 -Wall -Wextra -Wno-unused-parameter -Wno-nullability-completeness)
"$CC" $FLAGS -framework Foundation -framework SystemConfiguration src/daemon/main.m src/daemon/IHNetwork.m src/daemon/IHStore.m src/daemon/IHClients.m src/daemon/IHNativeVPN.m src/daemon/IHVPNConnector.m src/common/IHProtocol.m -o build/release/stage/var/jb/usr/libexec/ioshotspotd
"$CC" $FLAGS -framework Foundation -framework UIKit -framework CoreGraphics -framework QuartzCore src/app/main.m src/app/IHQRCode.m third_party/qrcodegen/c/qrcodegen.c src/common/IHProtocol.m src/common/IHHotspotCompatibility.m -o build/release/stage/var/jb/Applications/iOSHotspot.app/iOSHotspot
cp packaging/app-Info.plist build/release/stage/var/jb/Applications/iOSHotspot.app/Info.plist
python3 - <<'LICENSE'
from pathlib import Path
source = Path('third_party/qrcodegen/c/qrcodegen.c').read_text()
license = source[:source.index('*/') + 2]
Path('build/release/stage/var/jb/Applications/iOSHotspot.app/Acknowledgements.txt').write_text(license + '\n\n' + Path('third_party/libroot/LICENSE.md').read_text())
LICENSE
cp packaging/icons/AppIcon*.png build/release/stage/var/jb/Applications/iOSHotspot.app/
cp packaging/daemon.plist build/release/stage/var/jb/Library/LaunchDaemons/com.ssdsl.ioshotspot.plist
"$SIGNER" -Spackaging/daemon-entitlements.plist build/release/stage/var/jb/usr/libexec/ioshotspotd
"$SIGNER" -Spackaging/app-entitlements.plist build/release/stage/var/jb/Applications/iOSHotspot.app/iOSHotspot
mkdir -p build/release/stage/var/jb/Library/ControlCenter/Bundles/iOSHotspotCC.bundle build/release/stage/var/jb/Library/PreferenceBundles/iOSHotspotPrefs.bundle build/release/stage/var/jb/Library/PreferenceLoader/Preferences
"$CC" $FLAGS -arch arm64e -dynamiclib -Ithird_party/theos-headers -F"$SDK/System/Library/PrivateFrameworks" -framework Foundation -framework UIKit -framework ControlCenterUIKit src/cc/IHControlModule.m src/cc/IHControlAction.m src/cc/IHActivatorBridge.m src/common/IHProtocol.m -o build/release/stage/var/jb/Library/ControlCenter/Bundles/iOSHotspotCC.bundle/iOSHotspotCC
"$CC" $FLAGS -arch arm64e -dynamiclib -Ithird_party/theos-headers -F"$SDK/System/Library/PrivateFrameworks" -framework Foundation -framework UIKit -framework Preferences src/prefs/IHRootController.m src/common/IHProtocol.m src/common/IHHotspotCompatibility.m -o build/release/stage/var/jb/Library/PreferenceBundles/iOSHotspotPrefs.bundle/iOSHotspotPrefs
cp packaging/cc-Info.plist build/release/stage/var/jb/Library/ControlCenter/Bundles/iOSHotspotCC.bundle/Info.plist
cp packaging/prefs-Info.plist build/release/stage/var/jb/Library/PreferenceBundles/iOSHotspotPrefs.bundle/Info.plist
cp packaging/icons/SettingsIcon*.png build/release/stage/var/jb/Library/ControlCenter/Bundles/iOSHotspotCC.bundle/
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" build/release/stage/var/jb/Library/ControlCenter/Bundles/iOSHotspotCC.bundle/Info.plist
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" build/release/stage/var/jb/Library/PreferenceBundles/iOSHotspotPrefs.bundle/Info.plist
cp packaging/entry.plist build/release/stage/var/jb/Library/PreferenceLoader/Preferences/iOSHotspot.plist
"$SIGNER" -S build/release/stage/var/jb/Library/ControlCenter/Bundles/iOSHotspotCC.bundle/iOSHotspotCC
"$SIGNER" -S build/release/stage/var/jb/Library/PreferenceBundles/iOSHotspotPrefs.bundle/iOSHotspotPrefs
mkdir -p build/release/stage/var/jb/Library/MobileSubstrate/DynamicLibraries
"$CC" $FLAGS -arch arm64e -dynamiclib -framework Foundation -install_name @rpath/iOSHotspotSource.dylib src/tweak/SourceHook.m -o build/release/stage/var/jb/Library/MobileSubstrate/DynamicLibraries/iOSHotspotSource.dylib
cp src/tweak/SourceHook.plist build/release/stage/var/jb/Library/MobileSubstrate/DynamicLibraries/iOSHotspotSource.plist
"$SIGNER" -S build/release/stage/var/jb/Library/MobileSubstrate/DynamicLibraries/iOSHotspotSource.dylib

# 仅构建并打包旧客户端宿主。
"$CC" $FLAGS -framework Foundation -framework SystemConfiguration src/daemon/native-vpn16.m src/daemon/IHNetwork.m -o build/release/stage/var/jb/usr/libexec/ioshotspot-vpn16
"$SIGNER" -Spackaging/daemon-entitlements.plist build/release/stage/var/jb/usr/libexec/ioshotspot-vpn16
"$CC" $FLAGS src/integrations/refresh.c -o build/release/stage/var/jb/usr/libexec/ioshotspot-ui-refresh
"$SIGNER" -S build/release/stage/var/jb/usr/libexec/ioshotspot-ui-refresh
"$CC" $FLAGS -framework Foundation -framework SystemConfiguration src/integrations/vpn-connect.m -o build/release/stage/var/jb/usr/libexec/ioshotspot-vpn-connect
"$SIGNER" -Spackaging/vpn-connect-entitlements.plist build/release/stage/var/jb/usr/libexec/ioshotspot-vpn-connect
"$CC" $FLAGS -framework Foundation src/integrations/paths.m src/common/IHProtocol.m -o build/release/stage/var/jb/usr/libexec/ioshotspot-paths
"$SIGNER" -Spackaging/daemon-entitlements.plist build/release/stage/var/jb/usr/libexec/ioshotspot-paths
for component in Misd Provider; do
 extraSources=();if [[ "$component" == Misd ]]; then extraSources+=(src/tweak/WiFiPrefix.m);fi
 frameworks=(-framework Foundation -framework SystemConfiguration)
 if [[ "$component" == Provider ]]; then frameworks+=(-framework NetworkExtension); fi
 "$CC" $FLAGS -arch arm64e -dynamiclib $frameworks src/tweak/Named16${component}.m $extraSources -o build/release/stage/var/jb/Library/MobileSubstrate/DynamicLibraries/iOSHotspotNamed16${component}.dylib
 cp src/tweak/Named16${component}.plist build/release/stage/var/jb/Library/MobileSubstrate/DynamicLibraries/iOSHotspotNamed16${component}.plist
 "$SIGNER" -S build/release/stage/var/jb/Library/MobileSubstrate/DynamicLibraries/iOSHotspotNamed16${component}.dylib
done
mkdir -p build/release/stage/DEBIAN
cp packaging/control packaging/preinst packaging/postinst packaging/prerm build/release/stage/DEBIAN/
chmod 755 build/release/stage/DEBIAN/{preinst,postinst,prerm}
dpkg-deb --root-owner-group -b build/release/stage "build/release/com.ssdsl.ioshotspot_${VERSION}_iphoneos-arm64.deb"
shasum -a 256 "build/release/com.ssdsl.ioshotspot_${VERSION}_iphoneos-arm64.deb"
