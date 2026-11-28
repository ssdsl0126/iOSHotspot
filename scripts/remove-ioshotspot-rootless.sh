#!/var/jb/usr/bin/sh
# rootless 专用：正常卸载失败后，备份并绕过本包维护脚本，再强制卸载。
set -eu
umask 077

prefix=/var/jb
backup_root=/var/mobile
package=com.newbie.ioshotspot
PATH="$prefix/usr/sbin:$prefix/usr/bin:$prefix/sbin:$prefix/bin:/usr/sbin:/usr/bin:/sbin:/bin"
LC_ALL=C
export PATH LC_ALL
dpkg="$prefix/usr/bin/dpkg"
query="$prefix/usr/bin/dpkg-query"
backup=
temporary=

fail() { printf '错误：%s\n' "$*" >&2; exit 1; }
cleanup() { if [ -n "$temporary" ]; then rm -f "$temporary"; fi; }
# 查询失败不能当成包已卸载，否则可能在数据库异常时误删仍被登记的文件。
package_state() {
    if value=$("$query" -W -f='${Status}' "$package" 2>"$1"); then
        printf '%s\n' "$value"
    elif grep -F 'no packages found matching' "$1" >/dev/null; then
        printf '\n'
    else
        cat "$1" >&2
        fail 'dpkg 无法查询软件包状态，未继续删除插件文件。'
    fi
}
trap cleanup 0
trap 'exit 130' INT
trap 'exit 143' TERM HUP

[ "$#" -eq 0 ] || fail '用法：sh remove-ioshotspot-rootless.sh'
[ "$(id -u)" = 0 ] || fail '请先运行 su，使用 root 权限执行。'
[ "$(uname -s)" = Darwin ] || fail '请在 iPhone 的越狱终端执行。'
[ -x "$dpkg" ] && [ -x "$query" ] || fail '未找到 /var/jb 下的 rootless dpkg。'
[ "$("$dpkg" --print-architecture)" = iphoneos-arm64 ] || fail '此脚本仅适用于 rootless iphoneos-arm64，不适用于 RootHide。'
command -v launchctl >/dev/null 2>&1 || fail '找不到 launchctl。'

backup=$(mktemp -d "$backup_root/ioshotspot-uninstall.XXXXXX")
printf '备份和日志：%s\n' "$backup"
state=$(package_state "$backup/query.log")
printf '%s\n' "$state" > "$backup/package-status"
present=true
case $state in ''|*' not-installed') present=false ;; esac

# 根据 dpkg 自己返回的路径定位脚本，兼容不同的 rootless 数据库目录。
control_prefix=
if [ "$present" = true ]; then
    "$query" -s "$package" > "$backup/package-info" 2>&1 || true
    "$query" -L "$package" > "$backup/package-files" 2>&1 || true
    for script in postinst prerm postrm preinst; do
        target=$("$query" --control-path "$package" "$script" 2>/dev/null || true)
        case $target in
            /*/info/"$package"."$script"|/*/info/"$package":iphoneos-arm64."$script")
                control_prefix=${target%"$script"}
                break
                ;;
        esac
    done
    if [ -n "$control_prefix" ]; then
        info_directory=${control_prefix%/*}
        database=${info_directory%/info}
        [ ! -f "$database/status" ] || cp -p "$database/status" "$backup/dpkg-status"
        for script in preinst postinst prerm postrm; do
            target=$control_prefix$script
            [ ! -L "$target" ] || fail "维护脚本是符号链接，未作修改：$target"
            if [ -e "$target" ]; then
                [ -f "$target" ] || fail "维护脚本不是普通文件：$target"
                cp -p "$target" "$backup/$script"
            fi
        done
    fi
fi

# 保留配置和恢复日志；即使强制卸载也不删除网络回滚记录。
data="$prefix/var/lib/$package"
if [ -d "$data" ]; then cp -Rp "$data" "$backup/plugin-data"; fi
daemon="$prefix/usr/libexec/ioshotspotd"
if [ -x "$daemon" ]; then
    if ! "$daemon" disable > "$backup/disable.log" 2>&1; then
        printf '%s\n' '提示：后台未完成停用，将继续尝试卸载；原始恢复记录已保留。'
    fi
fi

if [ "$present" = true ]; then
    printf '%s\n' '正在正常卸载 iOSHotspot……'
    if "$dpkg" --purge "$package" > "$backup/purge.log" 2>&1; then
        cat "$backup/purge.log"
    else
        cat "$backup/purge.log" >&2
        # 锁冲突不是维护脚本故障，不能在其他包管理任务期间修改脚本。
        if grep -Ei 'lock.*(locked|held|another process|temporarily unavailable)|unable to acquire.*lock|could not.*lock' "$backup/purge.log" >/dev/null; then
            fail "dpkg 正被占用。退出 Sileo/Zebra 等包管理器后重试，不要删除锁文件。日志：$backup"
        fi
        printf '%s\n' '正常卸载失败，正在准备强制卸载……'
        # 仅绕过本插件的维护脚本，不删除 dpkg 的 status、info 或锁文件。
        if [ -n "$control_prefix" ]; then
            for script in preinst postinst prerm postrm; do
                target=$control_prefix$script
                [ -e "$target" ] || continue
                [ -f "$target" ] && [ ! -L "$target" ] || fail "维护脚本类型异常：$target"
                temporary=$(mktemp "${target}.recovery.XXXXXX")
                printf '#!/var/jb/usr/bin/sh\n# 原脚本已由卸载修复工具备份。\nexit 0\n' > "$temporary"
                chmod 755 "$temporary"
                mv -f "$temporary" "$target"
                temporary=
            done
        fi
        for domain in system user/foreground user/501 gui/501; do
            launchctl bootout "$domain/$package" >/dev/null 2>&1 || true
        done
        if command -v killall >/dev/null 2>&1; then
            killall -TERM ioshotspotd iOSHotspot >/dev/null 2>&1 || true
        fi
        if ! "$dpkg" --force-remove-reinstreq --purge "$package" > "$backup/force-purge.log" 2>&1; then
            cat "$backup/force-purge.log" >&2
            fail "强制卸载仍失败，备份与日志保存在：$backup"
        fi
        cat "$backup/force-purge.log"
    fi
fi

remaining=$(package_state "$backup/final-query.log")
case $remaining in ''|*' not-installed') ;; *) fail "软件包仍未卸载：$remaining。日志：$backup" ;; esac

# dpkg 成功卸载后清理本包的固定文件，兼顾文件清单不完整的情况。
for domain in system user/foreground user/501 gui/501; do
    launchctl bootout "$domain/$package" >/dev/null 2>&1 || true
done
if command -v uicache >/dev/null 2>&1; then
    uicache -u "$prefix/Applications/iOSHotspot.app" > "$backup/uicache.log" 2>&1 || true
fi
for library in iOSHotspotSource iOSHotspotSharing iOSHotspotVPNMemory; do
    rm -f "$prefix/Library/MobileSubstrate/DynamicLibraries/$library.dylib" \
        "$prefix/Library/MobileSubstrate/DynamicLibraries/$library.plist"
done
rm -f "$prefix/Library/LaunchDaemons/$package.plist" \
    "$prefix/Library/PreferenceLoader/Preferences/iOSHotspot.plist" \
    "$prefix/usr/libexec/ioshotspotd" "$prefix/usr/libexec/ioshotspot-paths" \
    "$prefix/usr/libexec/ioshotspot-vpn-connect"
rm -rf "$prefix/Applications/iOSHotspot.app" \
    "$prefix/Library/ControlCenter/Bundles/iOSHotspotCC.bundle" \
    "$prefix/Library/PreferenceBundles/iOSHotspotPrefs.bundle"

printf '%s\n' '插件已卸载，正在处理 dpkg 的待配置任务……'
if ! "$dpkg" --configure -a > "$backup/configure.log" 2>&1; then
    cat "$backup/configure.log" >&2
    fail "插件已卸载，但其他待配置任务仍失败，请查看上述包名和日志：$backup"
fi
cat "$backup/configure.log"
if ! "$query" -W -f='${binary:Package}\t${Status}\n' > "$backup/all-package-status" 2> "$backup/status-check.log"; then
    cat "$backup/status-check.log" >&2
    fail "无法核对 dpkg 软件包状态，日志：$backup"
fi
: > "$backup/pending-packages"
while IFS="$(printf '\t')" read -r name status; do
    case $status in
        *' reinstreq '*) printf '%s: %s\n' "$name" "$status" >> "$backup/pending-packages" ;;
        *' installed'|*' config-files'|*' not-installed') ;;
        *) printf '%s: %s\n' "$name" "$status" >> "$backup/pending-packages" ;;
    esac
done < "$backup/all-package-status"
if [ -s "$backup/pending-packages" ]; then
    cat "$backup/pending-packages" >&2
    fail "仍有未完成或需要重装的软件包，日志：$backup"
fi
if ! "$dpkg" --audit > "$backup/audit.log" 2>&1; then
    cat "$backup/audit.log" >&2
    fail "dpkg 检查失败，日志：$backup"
fi
if [ -s "$backup/audit.log" ]; then
    printf '提示：dpkg 另有文件完整性提示，已保存至 %s/audit.log；本脚本未修改这些软件包。\n' "$backup"
else
    printf '%s\n' 'dpkg 一致性检查通过。'
fi
printf '\n%s\n' '完成：iOSHotspot 已卸载，dpkg 待配置任务及软件包状态检查通过。' \
    '请手动重启用户空间，使系统进程中已加载的插件模块完全退出。' \
    '配置、网络恢复记录和修复日志已保留；脚本不会自动执行 sbreload。'
printf '备份和日志：%s\n' "$backup"
