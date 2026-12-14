#!/usr/bin/env python3
"""给 NAS 上的 fnos_rpc.py 的 Client 加 upload_fpk 方法（官方手动安装上传协议）。

前端调用（AppStore-BcxqEG9P.js 逆向）：
    taskID = `app-upload` + uuid
    POST /app-center/v1/download/upload  multipart: taskID, file, [volumeID]
    → 轮询 GET /v1/download/status?downloadTaskId=<taskID>
注意：该端点 HTTP 恒 200，成败看 JSON code（20001 = 失败）。

用法：python3 patch_rpc_upload.py /tmp/rpc111/fnos_rpc.py
"""
import ast
import sys

MARK = "    def download_task_file"
ADD = '''    def upload_fpk(self, path: str, volume_id: int | None = None) -> str:
        """Upload a local FPK via the official manual-install endpoint. Returns taskID."""
        import mimetypes
        import uuid
        boundary = "fnosrpc" + uuid.uuid4().hex  # 分隔行 = "--" + boundary
        with open(path, "rb") as f:
            content = f.read()
        fname = path.rsplit("/", 1)[-1]
        task_id = "app-upload-" + uuid.uuid4().hex

        def field(name: str, value: str) -> bytes:
            return (f"--{boundary}\\r\\nContent-Disposition: form-data; name=\\"{name}\\"\\r\\n\\r\\n{value}\\r\\n").encode()

        body = field("taskID", task_id)
        if volume_id is not None:
            body += field("volumeID", str(volume_id))
        mime = mimetypes.guess_type(fname)[0] or "application/octet-stream"
        body += (f"--{boundary}\\r\\nContent-Disposition: form-data; name=\\"file\\"; filename=\\"{fname}\\"\\r\\n"
                 f"Content-Type: {mime}\\r\\n\\r\\n").encode() + content + b"\\r\\n"
        body += f"--{boundary}--\\r\\n".encode()
        code, r = self.http("POST", "/v1/download/upload", raw=body,
                            ctype=f"multipart/form-data; boundary={boundary}")
        if code != 200 or (isinstance(r, dict) and r.get("code") not in (0, None, 200)):
            raise RuntimeError(f"upload failed: {code} {json.dumps(r, ensure_ascii=False)[:300]}")
        return task_id

'''


def main() -> int:
    src = sys.argv[1]
    try:
        with open(src, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as e:
        print(f"cannot read {src}: {e}", file=sys.stderr)
        return 1
    start = text.find("    def upload_fpk")
    if start != -1:
        end = text.find(MARK, start)
        text = text[:start] + text[end:]
    if MARK not in text:
        print("anchor not found", file=sys.stderr)
        return 1
    text = text.replace(MARK, ADD + MARK, 1)
    ast.parse(text)
    try:
        with open(src, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as e:
        print(f"cannot write {src}: {e}", file=sys.stderr)
        return 1
    print("patched ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
