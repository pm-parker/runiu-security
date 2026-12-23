#!/usr/bin/env python3
"""按飞牛 fpk 正确结构打包（fnpack build --directory fpk 会把 app/ 平铺到包根，是错的）。

结构：ICON.PNG / ICON_256.PNG / manifest / cmd/{main,...} / config/ + app.tgz
app.tgz 内容 = fpk/app/ 下的全部文件与目录（server.py、ui/、cav/、yara/ ...），不带 app/ 前缀。
manifest 的 checksum = app.tgz 的 md5。
用法：python3 scripts/pack-fpk.py [版本号，默认读 fpk/app/VERSION]
"""
import hashlib, io, os, re, shutil, sys, tarfile, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "fpk")
OUT_DIR = os.path.join(ROOT, "dist")
os.makedirs(OUT_DIR, exist_ok=True)

ver = sys.argv[1] if len(sys.argv) > 1 else open(os.path.join(SRC, "app/VERSION")).read().strip()
man_path = os.path.join(SRC, "manifest")
man = open(man_path, encoding="utf-8").read()
man = re.sub(r"^version\s*=.*$", "version               = " + ver, man, count=1, flags=re.M)

# 1) app.tgz（排除 __pycache__ / appdata / var / *.sock）
buf = io.BytesIO()
skip_dirs = {"__pycache__", "appdata", "var", ".git"}
n = 0
with tarfile.open(fileobj=buf, mode="w:gz") as t:
    for base, dirs, files in os.walk(os.path.join(SRC, "app")):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for f in files:
            # BUILD_TIME 由下方 addfile 注入当前时间；源码目录里可能残留上次打包的旧文件（.gitignore 了但 os.walk 会扫到），
            # 不排除会出现同名双条目，解压工具取到哪个看实现 → 关于页「构建于」显示旧时间
            if f == "BUILD_TIME" or f.endswith((".sock", ".pid", ".pyc")):
                continue
            full = os.path.join(base, f)
            arc = os.path.relpath(full, os.path.join(SRC, "app"))
            t.add(full, arcname=arc)
            n += 1
    # 构建时间注入包内（不写源码目录，避免脏工作区）；server._pkg_build_time() 读它
    bt = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()).encode()
    ti = tarfile.TarInfo("BUILD_TIME"); ti.size = len(bt); ti.mode = 0o644
    t.addfile(ti, io.BytesIO(bt))
data = buf.getvalue()
md5 = hashlib.md5(data).hexdigest()
man = re.sub(r"^checksum\s*=.*$", "checksum              = " + md5, man, count=1, flags=re.M)
if "checksum" not in man:
    man = man.rstrip("\n") + "\nchecksum              = " + md5 + "\n"

out = os.path.join(OUT_DIR, f"runiu-security-{ver}.fpk")
with tarfile.open(out, "w:gz") as fpk:
    def add_bytes(name, b):
        ti = tarfile.TarInfo(name); ti.size = len(b); ti.mode = 0o644
        fpk.addfile(ti, io.BytesIO(b))
    add_bytes("app.tgz", data)
    add_bytes("manifest", man.encode("utf-8"))
    for top in ("ICON.PNG", "ICON_256.PNG"):
        p = os.path.join(SRC, top)
        if os.path.exists(p):
            fpk.add(p, arcname=top)
    for d in ("cmd", "config"):
        p = os.path.join(SRC, d)
        if os.path.isdir(p):
            for base, dirs, files in os.walk(p):
                for f in files:
                    full = os.path.join(base, f)
                    fpk.add(full, arcname=os.path.relpath(full, SRC))
print(f"{out}  ({os.path.getsize(out)/1e6:.1f} MB, app files={n}, checksum={md5})")
