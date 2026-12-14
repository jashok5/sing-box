#!/usr/bin/env python3
"""Prepare isolated HarmonyOS source and dependencies; never edit the module cache."""
from pathlib import Path
import json
import shutil
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
go = str(Path(sys.argv[1]).resolve())
stage = root / 'build/harmony/source'


def run(*args, cwd=root):
    return subprocess.check_output([go, *args], cwd=cwd, text=True).strip()


def copy(source, target, **kwargs):
    if target.exists():
        for path in [target, *target.rglob('*')]:
            if path.is_dir():
                path.chmod(0o755)
        shutil.rmtree(target)
    shutil.copytree(source, target, **kwargs)
    for path in [target, *target.rglob('*')]:
        if path.is_dir():
            path.chmod(0o755)


def patch(base, relative, old, new, count=1):
    path = base / relative
    text = path.read_text()
    if text.count(old) != count:
        raise SystemExit(f'Patch anchor changed: {path}; expected {count} matches')
    path.chmod(0o644)
    path.write_text(text.replace(old, new))


copy(root, stage, ignore=shutil.ignore_patterns(
    '.git', 'build', 'dist', 'vendor', '.idea', '*.xcframework', '*.aar'))


def dependency(module, name):
    info = json.loads(run('list', '-m', '-json', module))
    if not info.get('Dir'):
        run('mod', 'download', module)
        info = json.loads(run('list', '-m', '-json', module))
    target = root / 'build/harmony/deps' / name
    copy(Path(info['Dir']), target)
    run('mod', 'edit', f'-replace={module}={target}', cwd=stage)
    return target


patch(stage, 'experimental/libbox/service.go', '\toptions.Name, err = getTunnelName(tunFd)\n', '''\tif named, ok := w.iif.(interface{ TunName() string }); ok && named.TunName() != "" {
\t\toptions.Name = named.TunName()
\t} else {
\t\toptions.Name, err = getTunnelName(tunFd)
\t}
''')
patch(stage, 'common/dialer/default.go', '\tdefaultDialer := &DefaultDialer{\n', '''\t// HarmonyOS 的平台回调已按物理 NetConn ID 绑定 socket。
\tnetworkStrategy = nil
\tdefaultNetworkStrategy = false
\tdefaultDialer := &DefaultDialer{
''')
gvisor = dependency('github.com/sagernet/gvisor', 'gvisor')
patch(gvisor, 'pkg/tcpip/link/fdbased/endpoint.go', '\tPreConfigured bool\n',
      '\tPreConfigured bool\n\tForceNonSocket bool // 仅用于系统授权的鸿蒙 VPN TUN fd。\n')
patch(gvisor, 'pkg/tcpip/link/fdbased/endpoint.go', '\t\tisSocket, err := IsSocketFD(fd)\n', '''\t\tvar isSocket bool
\t\tvar err error
\t\tif !opts.ForceNonSocket {
\t\t\tisSocket, err = IsSocketFD(fd)
\t\t}
''')
tun = dependency('github.com/sagernet/sing-tun', 'sing-tun')
patch(tun, 'tun_linux_gvisor.go', '\t\t\tFDs:                  []int{t.tunFd},\n',
      '\t\t\tFDs:                  []int{t.tunFd},\n\t\t\tForceNonSocket:       true,\n', count=2)
run('mod', 'tidy', cwd=stage)
print(f'Prepared standalone HarmonyOS sources: {stage}')
