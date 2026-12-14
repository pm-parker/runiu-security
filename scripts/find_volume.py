#!/usr/bin/env python3
"""在 NAS 上以 root 运行：找飞牛存储卷 id（应用中心安装需要的 volumeID）。"""
import json
import subprocess

psql = ["psql", "-U", "postgres", "-d", "trim", "-Atc"]
q = "select k, left(v::text, 500) from kv_storage where k ilike '%vol%' or k ilike '%stor%' or k ilike '%disk%' or k ilike '%space%' limit 15"
print(subprocess.run(psql + [q], capture_output=True, text=True).stdout)

for sock in ("/var/run/trim_srv.socket", "/var/run/trim_http_cgi.socket", "/var/run/trim_cgi.socket"):
    print("---", sock)
    r = subprocess.run(["curl", "-s", "-m", "3", "--unix-socket", sock,
                        "http://localhost/v1/volume/list"], capture_output=True, text=True)
    print(r.stdout[:300] or r.stderr[:200])
    r = subprocess.run(["curl", "-s", "-m", "3", "--unix-socket", sock,
                        "http://localhost/storage/v1/volume/list"], capture_output=True, text=True)
    print(r.stdout[:300] or r.stderr[:200])
