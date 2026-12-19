"""pytest 全局夹具：KVRT 三协议同意默认「已同意」。

engine_kvrt.scan_paths 现在把 consent 当作可用性的一部分（未同意不 fork，-accepteula 会代签 KSN）。
既有 14 个 KVRT 测试都 mock available=True 模拟「KVRT 可用」，语义上包含「用户已同意」；
这里给它们一个默认同意，避免逐个改。真正的闸契约由 tests/test_kvrt_consent.py 显式控制（不走这个夹具）。
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fpk", "app"))


@pytest.fixture(autouse=True)
def _kvrt_consent_granted_by_default(request):
    import engine_kvrt
    if "test_kvrt_consent" in str(request.fspath):
        yield  # 闸契约测试自己控制 consent_fn
        return
    prev = engine_kvrt._consent_fn
    engine_kvrt._consent_fn = lambda: True
    try:
        yield
    finally:
        engine_kvrt._consent_fn = prev
