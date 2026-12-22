#!/usr/bin/env python3
"""生成阳光学院 RaasPortal 密码密文。

算法（逆向自门户 tp/YG/js/index.js 的 encode()）：
    plaintext = 4位随机字符(取自 base64 字母表前61个) + 明文密码
    ZeroPadding 到 16 字节整数倍
    AES-128-ECB 加密，key = b'5a3b9f207411a8ed'
    输出 hex

路由器上没有 openssl 命令行，因此在本机预先算好 N 组密文（每组随机前缀不同），
写入 /etc/campus-auth.conf 的 CAMPUS_PASS_CIPHERS，登录时随机选一组。

用法：
    python gen_ciphers.py <密码> [-n 24]        # 打印空格分隔的密文列表
    python gen_ciphers.py <密码> -n 24 --conf   # 打印可直接写入配置文件的片段
"""
import argparse
import random
import shutil
import subprocess
import sys

CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'[:61]
KEY = '5a3b9f207411a8ed'
BLOCK = 16


def encode_pw(password: str, prefix: str | None = None) -> str:
    if len(password) >= 24:
        raise ValueError('密码长度必须小于 24 个字符（门户限制）')
    prefix = prefix or ''.join(random.choice(CHARS) for _ in range(4))
    data = (prefix + password).encode('utf-8')
    if len(data) % BLOCK:
        data += b'\x00' * (BLOCK - len(data) % BLOCK)
    out = subprocess.run(
        ['openssl', 'enc', '-aes-128-ecb', '-K', KEY.encode().hex(), '-nopad'],
        input=data, capture_output=True, check=True,
    )
    return out.stdout.hex()


def main() -> int:
    ap = argparse.ArgumentParser(description='生成 RaasPortal 密码密文')
    ap.add_argument('password', help='校园网明文密码')
    ap.add_argument('-n', type=int, default=24, help='生成密文组数（默认 24）')
    ap.add_argument('--conf', action='store_true', help='输出配置文件片段')
    args = ap.parse_args()

    if shutil.which('openssl') is None:
        print('错误：未找到 openssl 命令，请安装 OpenSSL 或 Git for Windows 后再运行', file=sys.stderr)
        return 1

    ciphers = [encode_pw(args.password) for _ in range(args.n)]
    joined = ' '.join(ciphers)
    if args.conf:
        print('CAMPUS_PASS_CIPHERS="%s"' % joined)
    else:
        print(joined)
    return 0


if __name__ == '__main__':
    sys.exit(main())
