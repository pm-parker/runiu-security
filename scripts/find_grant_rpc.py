#!/usr/bin/env python3
"""NAS 上 root 运行：找 perm 的取值（readOnly/readWrite 等）及 be(...) 调用点。"""
import re
import glob

for f in glob.glob("/usr/trim/www/assets/Setting-*.js") + glob.glob("/usr/trim/www/assets/index-*.js"):
    try:
        with open(f, encoding="utf-8", errors="replace") as fh:
            s = fh.read()
    except OSError:
        continue
    name = f.rsplit("/", 1)[-1]
    # 调用 be({...}, X) 的 X 字面量
    for m in re.finditer(r"be\(\{\.\.\.[a-zA-Z_$]{1,3}\},\s*([^)]{1,60})\)", s):
        print(name, "be(...,", m.group(1), ")")
    for m in re.finditer(r"be\(\{[^}]{0,120}\},\s*`([^`]{1,40})`", s):
        print(name, "be(..., `", m.group(1), "`)")
    # perm 候选字面量
    cands = set(re.findall(r"[\"'`](readOnly|readwrite|readWrite|read_only|read_write|rw|wr|r|w)[\"'`]", s))
    # 只要靠近 perm 上下文的
    for m in re.finditer(r"perm[^a-zA-Z]{0,12}[\"'`]([A-Za-z_]{1,20})[\"'`]", s):
        print(name, "perm=", m.group(1), "ctx:", s[max(0, m.start() - 90): m.end() + 60].replace("\n", " "))
    # Switch / RadioGroup 的 value
    for m in re.finditer(r"(readOnly|readwrite|readWrite)[\"'`]\s*[,:\]]", s):
        print(name, "lit:", s[max(0, m.start() - 100): m.end() + 60].replace("\n", " "))
