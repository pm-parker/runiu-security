#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V3 · 写入边界守卫。

教训（12-12 事故）：旧版 server.py 默认把 socket 与数据目录放 /tmp（系统盘），
1.5 GB 栈 + 运行数据落满 63 GB 系统盘，/vol1 被 BTRFS forced readonly。

规则：应用只能写 $TRIM_PKGVAR（飞牛给每个应用的持久目录，在数据卷上）。
启动时校验；任何落点命中系统盘路径 → 拒绝启动并给出可读原因。
"""
import os
import re
import sys

# 绝对不允许写入的前缀（系统盘 + 系统配置 + 第三方安装位置）
FORBIDDEN_PREFIXES = (
    "/tmp", "/var/tmp", "/dev/shm", "/run",
    "/etc", "/opt", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/proc", "/sys",
    "/var/lib", "/var/log", "/var/cache", "/var/run",
    "/home", "/srv",
)
# 旧版遗留路径（即使存在也不应再用）
LEGACY = ("/tmp/elastic-defend.sock", "/tmp/elastic-defend-var", "/var/lib/elastic-defend", "/opt/Elastic", "/usr/bin/elastic-agent")


def _norm(p):
    p = os.path.realpath(p)
    return p if p.endswith("/") else p + "/"


def check_writable_root(root):
    """校验数据目录是否落在允许的位置。返回 (ok, reason)。"""
    if not root:
        return False, "数据目录未设置（应使用 $TRIM_PKGVAR）"
    real = _norm(root)
    for pre in FORBIDDEN_PREFIXES:
        if real.startswith(pre + "/"):
            return False, f"数据目录 {root} 位于系统路径 {pre}（12-12 事故根因），拒绝启动。请通过飞牛应用中心启动本应用。"
    if not re.match(r"^/vol\d+/(?:@appshare|@appcenter|@appdata|@home|@tmp)/", real) and not real.startswith("/vol"):
        return False, f"数据目录 {root} 不在数据卷 /vol* 上，拒绝启动"
    return True, ""


def assert_no_legacy_writes(paths):
    """检查应用将要写的路径没有命中旧版遗留位置。返回问题列表。"""
    bad = []
    for p in paths:
        if not p:
            continue
        r = os.path.realpath(p)
        for leg in LEGACY:
            if r == leg or r.startswith(leg + "/"):
                bad.append(p)
    return bad


def check_not_root():
    """按飞牛开发者 FAQ：Web/后台进程不得以 root 运行。返回 (ok, reason)。"""
    if os.geteuid() == 0:
        return False, "本应用必须以包用户运行（privilege run-as=package），检测到 euid=0，拒绝启动"
    return True, ""


def dev_mode():
    """本地冒烟测试开关：仅当 DEFEND_DEV=1 且不在飞牛真机（无 /usr/trim）时生效，生产环境永远 False。"""
    return os.environ.get("DEFEND_DEV") == "1" and not os.path.exists("/usr/trim")


def enforce(data_dir, extra_paths=()):
    """启动期一键校验：非 root + 数据目录在数据卷 + 无遗留路径。失败直接 exit(1) 并打印原因到 stderr。"""
    problems = []
    ok, why = check_not_root()
    if not ok:
        problems.append(why)
    ok, why = check_writable_root(data_dir)
    if not ok:
        problems.append(why)
    legacy_hits = assert_no_legacy_writes([data_dir, *extra_paths])
    if legacy_hits:
        problems.append("以下路径命中旧版遗留位置，请迁移到 $TRIM_PKGVAR：" + ", ".join(legacy_hits))
    if problems and dev_mode():
        print("guard: [DEV] 跳过校验：" + " | ".join(problems), file=sys.stderr)
        return True
    if problems:
        for p in problems:
            print("guard: " + p, file=sys.stderr)
        return False
    return True
