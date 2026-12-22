#!/usr/bin/env python3
"""部署校园网自动认证服务到 OpenWrt / ImmortalWrt 路由器（通过 plink/SSH）。

用法（在 Windows 本机执行）：
    python tools/deploy.py --password <路由器root密码>            # 全量部署并启动服务
    python tools/deploy.py --password <密码> --status            # 查看路由器上的认证状态
    python tools/deploy.py --password <密码> --cmd "命令"        # 在路由器上执行任意命令

依赖：PuTTY 的 plink.exe（默认路径 C:/Program Files/PuTTY/plink.exe 或 PATH 中）。
"""
import argparse
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTER_DIR = os.path.join(ROOT, 'router')

# (本地文件, 路由器路径, 权限)
FILES = [
    ('campus-auth.sh',   '/usr/share/campus-auth/backend.sh',    0o755),
    ('campus-auth.conf', '/etc/campus-auth.conf',                0o600),
    ('campus-auth.init', '/etc/init.d/campus-auth',              0o755),
    ('99-campus-auth',   '/etc/hotplug.d/iface/99-campus-auth',  0o755),
    ('campus-auth-api',  '/www/cgi-bin/campus-auth-api',         0o755),
    ('luci-app-campus-auth.json',     '/usr/share/luci/menu.d/luci-app-campus-auth.json', 0o644),
    ('luci-app-campus-auth.acl.json', '/usr/share/rpcd/acl.d/luci-app-campus-auth.json',  0o644),
    ('campus-auth.js',   '/www/luci-static/resources/view/campus-auth.js', 0o644),
]

# 不再自动删除任何文件（网页插件已恢复保留）
REMOVE_FILES = [
    '/usr/bin/campus-auth.sh',   # 旧命令行入口（已移到内部目录，不再作为命令暴露）
]


def find_plink() -> str:
    candidates = [
        shutil.which('plink'),
        r'C:\Program Files\PuTTY\plink.exe',
        r'C:\Program Files (x86)\PuTTY\plink.exe',
    ]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    sys.exit('错误：未找到 plink.exe（请安装 PuTTY 或把 plink 加入 PATH）')


def ssh(plink: str, host: str, user: str, pw: str, cmd: str,
        stdin_data: bytes | None = None, timeout: int = 60):
    args = [plink, '-batch', '-ssh', '-pw', pw, f'{user}@{host}', cmd]
    r = subprocess.run(args, input=stdin_data, capture_output=True, timeout=timeout)
    out = r.stdout.decode('utf-8', 'replace')
    err = r.stderr.decode('utf-8', 'replace')
    return r.returncode, out, err


def run_or_die(plink, host, user, pw, cmd, stdin_data=None, timeout=60):
    rc, out, err = ssh(plink, host, user, pw, cmd, stdin_data, timeout)
    if out.strip():
        print(out.rstrip())
    if rc != 0:
        print(err.rstrip(), file=sys.stderr)
        sys.exit(f'远程命令失败 (exit={rc}): {cmd[:80]}')
    return out


def do_deploy(plink, host, user, pw):
    print('== 1/5 上传文件 ==')
    for local, remote, mode in FILES:
        path = os.path.join(ROUTER_DIR, local)
        if not os.path.exists(path):
            sys.exit(f'缺少本地文件: {path}')
        data = open(path, 'rb').read().replace(b'\r\n', b'\n')
        cmd = f'mkdir -p "$(dirname {remote})" && cat > {remote} && chmod {mode:o} {remote} && echo OK {remote}'
        run_or_die(plink, host, user, pw, cmd, stdin_data=data)
    print('== 2/5 开机自启 ==')
    run_or_die(plink, host, user, pw, '/etc/init.d/campus-auth enable && echo enabled')
    print('== 3/5 重启服务 ==')
    run_or_die(plink, host, user, pw,
               '/etc/init.d/campus-auth restart; sleep 2; pgrep -f "backend.sh daemon" >/dev/null && echo daemon-running || echo daemon-NOT-running')
    print('== 4/5 清理旧文件并刷新 LuCI ==')
    rm_cmd = ('rm -f ' + ' '.join(REMOVE_FILES)) if REMOVE_FILES else 'true'
    run_or_die(plink, host, user, pw,
               rm_cmd + '; rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache; /etc/init.d/rpcd restart; /etc/init.d/uhttpd reload; sleep 1; echo luci-refreshed')
    print('== 5/5 状态 ==')
    time.sleep(1)
    run_or_die(plink, host, user, pw, '/usr/share/campus-auth/backend.sh status || true')


def main() -> int:
    ap = argparse.ArgumentParser(description='部署校园网认证服务到 OpenWrt 路由器')
    ap.add_argument('--host', default='192.168.2.1', help='路由器地址（默认 192.168.2.1）')
    ap.add_argument('--user', default='root', help='SSH 用户名（默认 root）')
    ap.add_argument('--password', required=True, help='SSH 密码')
    ap.add_argument('--status', action='store_true', help='只查看认证状态')
    ap.add_argument('--cmd', help='在路由器上执行任意命令')
    args = ap.parse_args()

    plink = find_plink()
    rc, out, err = ssh(plink, args.host, args.user, args.password, 'echo SSH-OK')
    if 'SSH-OK' not in out:
        print(err.rstrip(), file=sys.stderr)
        sys.exit('SSH 连接失败，请检查路由器地址/密码/网线')
    print('SSH 连接正常')

    if args.cmd:
        run_or_die(plink, args.host, args.user, args.password, args.cmd)
        return 0
    if args.status:
        run_or_die(plink, args.host, args.user, args.password,
                   '/usr/share/campus-auth/backend.sh status || true')
        return 0
    do_deploy(plink, args.host, args.user, args.password)
    return 0


if __name__ == '__main__':
    sys.exit(main())
