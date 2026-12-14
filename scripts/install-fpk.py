#!/usr/bin/env python3
"""飞牛安全中心全新安装：走 fnOS app-center 官方 API（在 NAS 本机运行）。

序列（与飞牛 UI 相同，实机验证过）：
    download/task(file) → download/status 到 status==2 → 取 version/packageType
    → install/info（拿 fingerprint）→ install/task（signatureConfirmation=纯字符串指纹）
    → install/status {appName, version} 轮询 → installed 列表确认 running
注意：已安装的应用不能走 install（要先卸载）；升级用 upgrade-fpk.py。

用法：python3 install-fpk.py /tmp/elastic-defend-X.Y.Z.fpk
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fnos_rpc import Client  # noqa: E402

APP = "elastic-defend"


def main(path: str) -> int:
    c = Client()
    c.login()
    print(f"login ok (admin={c.admin})")

    def find():
        _, r = c.http("GET", "/v1/app/installed?language=zh-CN")
        for a in (r.get("data") or {}).get("list") or []:
            if a.get("appName") == APP:
                return a
        return None

    existing = find()
    if existing:
        print(f"{APP} 已安装（{existing.get('version')}），请先卸载或用 upgrade-fpk.py")
        return 1

    tid = c.download_task_file(path)
    print(f"download task: {tid}")
    data = {}
    for _ in range(120):
        data = c.download_status(tid).get("data") or {}
        if data.get("status") == 2:
            break
        if data.get("status") not in (None, 0, 1):
            print(f"download failed: {json.dumps(data, ensure_ascii=False)[:300]}")
            return 1
        time.sleep(1)
    else:
        print(f"download timeout: {json.dumps(data, ensure_ascii=False)[:200]}")
        return 1
    ptype, version = data.get("packageType") or "path", data.get("version") or ""
    print(f"package received: version={version} packageType={ptype}")

    code, r = c.http("GET", f"/v1/install/info?appName={APP}&version={version}&packageType={ptype}"
                          f"&downloadTaskId={tid}&language=zh-CN")
    info = r.get("data") or {}
    fp = ((info.get("packageVerification") or {}).get("fingerprint")) or ""
    print(f"install/info: http={code} code={r.get('code')} fingerprint={'yes' if fp else 'none'}")

    sysp = {"agreedToProtocol": True, "immediateStart": True}
    wiz = info.get("wizardInfo") or {}
    if wiz.get("installedVolumeID"):
        sysp["installVolumeID"] = wiz["installedVolumeID"]
    if fp:
        sysp["signatureConfirmation"] = fp   # 纯字符串；传对象会 10030
    body = {"appName": APP, "version": version, "packageType": ptype,
            "systemParameters": sysp, "customParameters": [], "downloadTaskId": tid}
    code, r = c.http("POST", "/v1/install/task", body=body)
    print(f"install/task: http={code} {json.dumps(r, ensure_ascii=False)[:300]}")
    if code != 200 or r.get("code") not in (0, None):
        return 1

    task = (r.get("data") or {}).get("taskId") or ""
    last = None
    for i in range(400):
        # 飞牛 UI 轮询的是 {taskId}；传 appName/version 会返回 status=None（实测）
        _, s = c.http("POST", "/v1/install/status", body={"taskId": task})
        d = s.get("data") or {}
        snap = (d.get("status"), d.get("progress"), (d.get("outputText") or "")[:100])
        if snap != last:
            print(f"t+{i}s status={snap[0]} progress={snap[1]} out={snap[2]!r}")
            last = snap
        if d.get("status") in (2, 3, 4, 5):
            break
        time.sleep(1)

    a = find()
    if a:
        print(f"FINAL: {APP} version={a.get('version')} status={a.get('status')}")
        return 0
    print("not in installed list")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/elastic-defend.fpk"))
