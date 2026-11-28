#!/usr/bin/env python3
"""在临时目录隔离执行卸载脚本，不访问手机或宿主的包数据库。"""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parents[1] / 'scripts/remove-ioshotspot-rootless.sh'
PACKAGE = 'com.newbie.ioshotspot'
MOCK = r'''
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
root = pathlib.Path(os.environ['TEST_ROOT'])
mode = os.environ['TEST_MODE']
with (root/'trace').open('a') as output:
    output.write(json.dumps([name] + args) + '\n')
if name == 'id':
    print('501' if mode == 'nonroot' else '0')
elif name == 'uname':
    print('Darwin')
elif name == 'dpkg-query':
    if args[0] == '-W':
        if len(args) == 2:
            print('another.package\tinstall ok half-configured' if mode == 'audit-issues' else 'another.package\tinstall ok installed')
            sys.exit(0)
        if mode == 'query-error':
            print('dpkg-query: error: parsing file status', file=sys.stderr)
            sys.exit(2)
        if not (root/'installed').exists():
            print('dpkg-query: no packages found matching com.newbie.ioshotspot', file=sys.stderr)
            sys.exit(1)
        print('install reinstreq half-configured')
    elif args[0] == '--control-path':
        path = root/'jb/Library/dpkg/info'/('com.newbie.ioshotspot.' + args[2])
        if path.exists(): print(path)
        else: sys.exit(1)
    else:
        print('Package: com.newbie.ioshotspot')
elif name == 'dpkg':
    if args == ['--print-architecture']:
        print('iphoneos-arm64e' if mode == 'roothide' else 'iphoneos-arm64')
    elif args == ['--purge', 'com.newbie.ioshotspot']:
        if mode == 'locked':
            print('dpkg: error: dpkg frontend lock was locked by another process with pid 123', file=sys.stderr)
            sys.exit(2)
        if mode in ('force', 'force-failed'):
            print('dpkg: installed package pre-removal script returned error exit status 1', file=sys.stderr)
            sys.exit(1)
        (root/'installed').unlink()
        print('正常卸载成功')
    elif args == ['--force-remove-reinstreq', '--purge', 'com.newbie.ioshotspot']:
        for script in ('preinst', 'postinst', 'prerm', 'postrm'):
            path = root/'jb/Library/dpkg/info'/('com.newbie.ioshotspot.' + script)
            assert 'exit 0' in path.read_text() and '原脚本' in path.read_text()
        if mode == 'force-failed': sys.exit(1)
        (root/'installed').unlink()
        print('强制卸载成功')
    elif args == ['--configure', '-a']:
        if mode == 'configure-failed':
            print('another.package: dependency problems', file=sys.stderr)
            sys.exit(1)
    elif args == ['--audit']:
        if mode == 'audit-issues': print('another.package is only half configured')
        if mode == 'audit-existing': print('firmware virtual dependency is missing md5sums')
    else:
        raise AssertionError(args)
elif name == 'ioshotspotd':
    assert args == ['disable']
    if mode == 'force': sys.exit(1)
elif name == 'launchctl':
    assert args[0] == 'bootout' and args[1].endswith('/com.newbie.ioshotspot')
elif name == 'killall':
    assert args == ['-TERM', 'ioshotspotd', 'iOSHotspot']
elif name == 'uicache':
    assert args == ['-u', str(root/'jb/Applications/iOSHotspot.app')]
else:
    raise AssertionError(name)
'''

checks = 0

def check(condition, message):
    global checks
    assert condition, message
    checks += 1

subprocess.run(['/bin/sh', '-n', str(SOURCE)], check=True)
for mode in ('normal', 'force', 'locked', 'force-failed', 'configure-failed',
             'audit-issues', 'audit-existing', 'absent', 'nonroot', 'roothide', 'query-error'):
    with tempfile.TemporaryDirectory(prefix='ih-uninstall-') as temporary:
        root = Path(temporary)
        prefix = root/'jb'
        commands = prefix/'usr/bin'
        commands.mkdir(parents=True)
        backup_root = root/'mobile'
        backup_root.mkdir()
        mock = root/'mock'
        mock.write_text('#!' + sys.executable + '\n' + MOCK)
        mock.chmod(0o755)
        for name in ('id', 'uname', 'dpkg', 'dpkg-query', 'launchctl', 'killall', 'uicache'):
            (commands/name).symlink_to(mock)
        daemon = prefix/'usr/libexec/ioshotspotd'
        daemon.parent.mkdir(parents=True)
        daemon.symlink_to(mock)
        info = prefix/'Library/dpkg/info'
        info.mkdir(parents=True)
        (info.parent/'status').write_text('原始状态数据库\n')
        for name in ('preinst', 'postinst', 'prerm', 'postrm'):
            (info/(PACKAGE+'.'+name)).write_text('#!/bin/sh\nexit 1\n')
        unrelated = info/'another.package.prerm'
        unrelated.write_text('不得修改其他包')
        app = prefix/'Applications/iOSHotspot.app'
        app.mkdir(parents=True)
        (app/'plugin').write_text('插件文件')
        data = prefix/'var/lib'/PACKAGE
        data.mkdir(parents=True)
        (data/'network-journal.json').write_text('{"recovery":"preserve"}')
        if mode != 'absent': (root/'installed').touch()
        script = root/'run.sh'
        script.write_text(SOURCE.read_text().replace('prefix=/var/jb\n', f'prefix="{prefix}"\n', 1)
                          .replace('backup_root=/var/mobile\n', f'backup_root="{backup_root}"\n', 1))
        result = subprocess.run(['/bin/sh', str(script)], env=os.environ | {'TEST_ROOT':str(root), 'TEST_MODE':mode},
                                text=True, capture_output=True, timeout=30)
        calls = [json.loads(line) for line in (root/'trace').read_text().splitlines()]
        success = mode in ('normal', 'force', 'absent', 'audit-existing')
        check((result.returncode == 0) == success, (mode, result.stdout, result.stderr))
        forced = ['dpkg', '--force-remove-reinstreq', '--purge', PACKAGE]
        check((forced in calls) == (mode in ('force', 'force-failed')), (mode, '强制卸载边界'))
        check(unrelated.read_text() == '不得修改其他包', (mode, '其他包脚本保持原样'))
        check((info.parent/'status').read_text() == '原始状态数据库\n', (mode, '不手动改写数据库'))
        check((data/'network-journal.json').exists(), (mode, '保留网络恢复记录'))
        check(all('SpringBoard' not in call and 'sbreload' not in call for call in calls), (mode, '不刷新桌面'))
        if mode in ('locked', 'nonroot', 'roothide', 'query-error'):
            check((info/(PACKAGE+'.prerm')).read_text().endswith('exit 1\n'), (mode, '错误时不绕过维护脚本'))
            check(app.exists(), (mode, '错误时不清理包文件'))
        if success:
            check(not app.exists(), (mode, '清理插件固定目录'))
            check(['dpkg', '--configure', '-a'] in calls and ['dpkg', '--audit'] in calls, (mode, '运行配置和一致性检查'))
            check('检查通过' in result.stdout, (mode, '仅成功时报告完成'))
            if mode == 'audit-existing':
                check('文件完整性提示' in result.stdout and 'dpkg 一致性检查通过' not in result.stdout, (mode, '保留其他完整性提示且不误报一致性通过'))
        else:
            check('完成：iOSHotspot 已卸载' not in result.stdout, (mode, '不误报修复成功'))
        if mode in ('force', 'force-failed'):
            backups = list(backup_root.glob('ioshotspot-uninstall.*'))
            check(len(backups) == 1, (mode, '创建备份'))
            check((backups[0]/'prerm').read_text().endswith('exit 1\n'), (mode, '原始维护脚本备份完整'))
            check((backups[0]/'plugin-data/network-journal.json').exists(), (mode, '恢复记录备份完整'))
        print('PASS', mode)
print(f'{checks} rootless uninstall checks passed')
