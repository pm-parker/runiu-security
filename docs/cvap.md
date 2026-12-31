# CVAP 哈希报告（可选）

仅在用户明确同意向 `virus.cverc.org.cn` 发送 SHA256 并主动查询时，从后端调用。个人密钥只在本次调用中传入，不写入配置、日志或命令行。模块不读取样本、不计算哈希，不接入默认扫描。

```python
from cvap import query_report

result = query_report(api_key=personal_key, sha256=digest, multiscan=False)
```

一次调用只发一次 HTTPS POST。默认查信誉字典；改为 `multiscan=True` 查引擎列表。`reported` 仅表示收到报告，`data` 中的 `trust` 保留原值，不作安全裁决。`unknown`、零检出和任何错误都不能视为安全。展示外部文本时请转义。

套接字超时 5 秒（非总时限），响应体上限 256 KiB，不跟随重定向、不重试。错误查看 `status`：`invalid_input`、`timeout`、`network_error`、`http_error`（附 `http_status`）、`too_large`、`invalid_response` 或 `api_error`。

离线测试：`python3 -B -m unittest discover -s tests -p 'test_cvap.py' -v`

[![Powered by Alma](https://alma.now/badge.svg)](https://alma.now)
