#!/usr/bin/env python3
"""在 NAS 上运行（admin 登录）：查看/设置飞牛「应用访问目录授权」。
用法：
  python3 grant_access.py list
  python3 grant_access.py grant <appId> <path> [<path>...]
相当于 Web：应用中心 → 飞牛安全中心 → 权限 → 授权目录（管理员级，对所有用户生效）。"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fnos_rpc import Client  # noqa: E402

HOST = os.environ.get("FNOS_HOST", "127.0.0.1")


def main():
    c = Client()
    c.login()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    if cmd == "list":
        code, r = c.http("GET", "/v1/config/authorization-paths")
        print("admin auth-paths:", code, json.dumps(r, ensure_ascii=False)[:800])
        code, r = c.http("GET", "/v2/config/app/user/authorization-paths")
        print("user auth-paths:", code, json.dumps(r, ensure_ascii=False)[:800])
        return 0
    if cmd == "grant":
        app = sys.argv[2]
        paths = sys.argv[3:]
        # 先看现有结构（可能需要整表提交而非增量）
        code, r = c.http("GET", "/v1/config/authorization-paths")
        data = r.get("data") if isinstance(r, dict) else None
        print("existing:", code, json.dumps(data, ensure_ascii=False)[:600])
        for body in (
            {"appname": app, "paths": paths},
            {"appName": app, "paths": paths},
            {"appname": app, "path": paths[0]},
            {"appname": app, "authorizationPaths": paths},
            {"appname": app, "authPaths": paths},
        ):
            code, r = c.http("POST", "/v2/config/app/authorization-path", body=body)
            print("try", json.dumps(body, ensure_ascii=False), "->", code, json.dumps(r, ensure_ascii=False)[:300])
            if code == 200 and isinstance(r, dict) and r.get("code") in (0, None):
                print("OK")
                return 0
        return 1
    print("unknown cmd")
    return 2


if __name__ == "__main__":
    sys.exit(main())
