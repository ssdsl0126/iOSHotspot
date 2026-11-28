#!/usr/bin/env python3
"""隔离执行真实 postinst，覆盖通信延迟、恢复记录保护及真正的启动和回滚错误。"""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SERVICES = (
    "com.apple.MobileInternetSharing",
    "com.apple.wifid",
    "com.apple.UserEventAgent-System",
    "com.apple.runningboardd",
)
MOCK = '''#!/usr/bin/env python3
import json, os, pathlib, plistlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
prefix = os.environ['TEST_PREFIX']
native = os.environ['TEST_NATIVE']
rh = os.environ['TEST_ROOTHIDE'] == '1'
with open(os.environ['TEST_TRACE'], 'a') as output:
    output.write(json.dumps([name] + args) + '\\n')
if name == 'dpkg':
    print('iphoneos-arm64e' if rh else 'iphoneos-arm64')
elif name == 'dpkg-query':
    print(prefix + '/usr/libexec/ioshotspot-paths')
elif name in ('rootfs', 'jbroot'):
    source, target = (native, prefix) if name == 'rootfs' else (prefix, native)
    assert args[0].startswith(source + '/')
    print(target + args[0][len(source):])
elif name == 'ioshotspot-paths':
    if args[0] == 'resolve':
        print((native if rh else prefix) + args[1])
    elif args[0] == 'prepare':
        for path in ('var/lib/com.newbie.ioshotspot', 'var/run/com.newbie.ioshotspot', 'Library/LaunchDaemons'):
            (pathlib.Path(prefix) / path).mkdir(parents=True, exist_ok=True)
        value = {'Label': 'com.newbie.ioshotspot', 'ProgramArguments': [(native if rh else prefix) + '/usr/libexec/ioshotspotd']}
        (pathlib.Path(prefix) / 'Library/LaunchDaemons/com.newbie.ioshotspot.plist').write_bytes(plistlib.dumps(value))
    elif args[0] == 'verify-service':
        sys.exit(1 if os.environ.get('TEST_IPC_FAIL') == '1' else 0)
    else:
        raise AssertionError('安装阶段不应校验 Hook: ' + repr(args))
elif name == 'launchctl':
    if args[0] == 'print':
        domain, label = args[1].rsplit('/', 1)
        missing = os.environ.get('TEST_MISSING', '')
        sys.exit(0 if domain == 'system' and label != 'com.newbie.ioshotspot' and missing not in ('ALL', label) else 1)
    if args[0] == 'kickstart':
        label = args[-1].rsplit('/', 1)[-1]
        sys.exit(1 if os.environ.get('TEST_RELOAD_FAIL') in ('ALL', label) else 0)
    if args[0] == 'bootstrap':
        assert args[1] == 'system'
        value = plistlib.loads(pathlib.Path(args[2]).read_bytes())
        assert value['ProgramArguments'] == [(native if rh else prefix) + '/usr/libexec/ioshotspotd']
        if rh:
            assert value['__Patched'] is True
        sys.exit(1 if os.environ.get('TEST_BOOTSTRAP_FAIL') == '1' else 0)
elif name == 'ioshotspotd':
    assert args == ['disable'], '安装不得启用管理或开启热点'
    if os.environ.get('TEST_DISABLE_FAIL') == '1':
        sys.exit(1)
    if os.environ.get('TEST_KEEP_JOURNAL') != '1':
        (pathlib.Path(prefix) / 'var/lib/com.newbie.ioshotspot/network-journal.json').unlink(missing_ok=True)
else:
    assert name in ('uicache', 'killall')
'''

checks = 0


def check(value, message):
    global checks
    assert value, message
    checks += 1


subprocess.run(["/bin/sh", "-n", str(ROOT / "packaging/postinst")], check=True)
with tempfile.TemporaryDirectory(prefix="ih-install-hooks-") as temporary:
    base = Path(temporary)
    for roothide in (False, True):
        folder = base / ("roothide" if roothide else "rootless")
        commands = folder / "bin"
        commands.mkdir(parents=True)
        prefix = folder / "bootstrap with spaces"
        (prefix / "usr/libexec").mkdir(parents=True)
        mock = commands / "mock"
        mock.write_text(MOCK)
        mock.chmod(0o755)
        for name in ("dpkg", "dpkg-query", "rootfs", "jbroot", "launchctl", "uicache", "killall"):
            (commands / name).symlink_to(mock)
        for name in ("ioshotspot-paths", "ioshotspotd"):
            (prefix / "usr/libexec" / name).symlink_to(mock)
        trace = folder / "trace.jsonl"
        env = os.environ | {
            "PATH": str(commands) + os.pathsep + os.environ["PATH"],
            "TEST_PREFIX": str(prefix),
            "TEST_NATIVE": str(folder / 'native & "root"'),
            "TEST_ROOTHIDE": "1" if roothide else "0",
            "TEST_TRACE": str(trace),
        }
        scenarios = [("normal", {})]
        scenarios += [("missing-" + label, {"TEST_MISSING": label}) for label in SERVICES]
        scenarios += [("reload-failed-" + label, {"TEST_RELOAD_FAIL": label}) for label in SERVICES]
        scenarios += [("all-missing", {"TEST_MISSING": "ALL"}), ("all-reloads-failed", {"TEST_RELOAD_FAIL": "ALL"})]
        scenarios += [("own-bootstrap-failed", {"TEST_BOOTSTRAP_FAIL": "1"}), ("own-ipc-failed", {"TEST_IPC_FAIL": "1"})]
        scenarios += [("ipc-and-hosts-failed", {"TEST_IPC_FAIL": "1", "TEST_RELOAD_FAIL": "ALL"}),
                      ("rollback-command-failed", {"TEST_DISABLE_FAIL": "1"}),
                      ("rollback-journal-remains", {"TEST_KEEP_JOURNAL": "1"})]
        for name, extra in scenarios:
            trace.write_text("")
            data = prefix / "var/lib/com.newbie.ioshotspot"
            data.mkdir(parents=True, exist_ok=True)
            recovery = data / "network-journal.json"
            recovery.write_text('恢复原始网络所需记录')
            legacy = [data / file for file in ('vpn-native-session.json', 'vpn-native-state.json', 'vpn-native-journal.json')]
            for file in legacy:
                file.write_text('旧会话恢复记录')
            result = subprocess.run(["/bin/sh", str(ROOT / "packaging/postinst"), "configure"], env=env | extra, text=True, capture_output=True, timeout=15)
            calls = [json.loads(line) for line in trace.read_text().splitlines()]
            fatal = any(extra.get(flag) == "1" for flag in ("TEST_BOOTSTRAP_FAIL", "TEST_DISABLE_FAIL", "TEST_KEEP_JOURNAL"))
            deferred = extra.get("TEST_IPC_FAIL") == "1"
            check((result.returncode != 0) == fatal, (name, result.stderr))
            check(all(["launchctl", "print", "system/" + label] in calls for label in SERVICES), "每个宿主都尝试处理")
            check(not any(call[0] == "ioshotspot-paths" and call[1].startswith("verify-") and call[1] != "verify-service" for call in calls), "安装不校验任何 Hook")
            check(any(call[:2] == ["launchctl", "bootstrap"] for call in calls), "宿主重载问题不阻止状态后台启动")
            if not fatal:
                check(["killall", "-TERM", "iOSHotspot"] in calls and ["killall", "-KILL", "Preferences"] in calls, (name, "通信延迟时仍完成应用进程收尾", calls, result.stderr))
                check("安装未完成" not in result.stderr, "警告不触发安装失败提示")
            expected_disable = extra.get("TEST_BOOTSTRAP_FAIL") != "1" and not deferred
            check((["ioshotspotd", "disable"] in calls) == expected_disable, "后台未就绪时不再发送依赖通信的停用请求")
            preserve = fatal or deferred
            check(all(file.exists() == preserve for file in legacy), "仅确认回滚完成后才删除旧会话记录")
            check(recovery.exists() == preserve, "通信延迟或真实回滚失败时保留网络恢复日志")
            if deferred:
                check("后台通信暂未就绪，继续安装" in result.stderr and "保留旧会话恢复记录" in result.stderr, "通信超时给出明确警告及恢复提示")
                check(recovery.read_text() == '恢复原始网络所需记录' and all(file.read_text() == '旧会话恢复记录' for file in legacy), "延迟路径不修改恢复记录内容")
            failed_labels = SERVICES if extra.get("TEST_MISSING") == "ALL" or extra.get("TEST_RELOAD_FAIL") == "ALL" else [value for value in extra.values() if value in SERVICES]
            for label in failed_labels:
                check(label in result.stderr and "不要屏蔽" in result.stderr and "重启用户空间" in result.stderr, "警告明确服务、注入要求和恢复方法")
            check(not any(call[0] == "killall" and 'SpringBoard' in call for call in calls), "不自行刷新桌面")
            print("PASS", "RootHide" if roothide else "Rootless", name)
print(f"{checks} installation-flow checks passed")
