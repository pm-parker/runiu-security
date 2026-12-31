"""仅按显式请求查询 CVAP 哈希报告，不参与扫描或安全裁决。"""
import http.client
import json
import re
import socket
from contextlib import closing

_MAX_BYTES = 256 * 1024


def _parse(body, digest, multiscan, key):
    payload = json.loads(body.decode('utf-8'))
    if not isinstance(payload, dict) or type(payload.get('code')) is not int:
        return {'status': 'invalid_response'}
    if payload['code'] != 0:
        return {'status': 'api_error'}
    data = payload.get('data')
    if data in (None, [], {}, '', 'unknown'):
        return {'status': 'unknown'}

    if multiscan:
        if not isinstance(data, list):
            return {'status': 'invalid_response'}
        fields = ('name', 'malname', 'trust')
        rows = data
    else:
        if not isinstance(data, dict) or data.get('sha256') not in (digest, digest.upper()):
            return {'status': 'invalid_response'}
        fields = ('sha256', 'malware_name', 'trust', 'total_multiscan', 'positives_multiscan')
        rows = [data]

    reports = []
    unknown = True
    for row in rows:
        if not isinstance(row, dict):
            return {'status': 'invalid_response'}
        if multiscan and (not isinstance(row.get('name'), str) or not row['name'].strip()):
            return {'status': 'invalid_response'}
        # 只返回约定字段，不透传服务端消息、嵌套对象或回显的凭据。
        report = {k: row[k] for k in fields if k in row}
        for field, value in report.items():
            if value is None:
                continue
            if field in ('total_multiscan', 'positives_multiscan'):
                if type(value) is not int or value < 0:
                    return {'status': 'invalid_response'}
            elif field == 'trust' and type(value) is int:
                continue
            elif not isinstance(value, str) or key in value:
                return {'status': 'invalid_response'}
        if str(report.get('trust', '')).strip().lower() not in ('', 'unknown', 'none'):
            unknown = False
        reports.append(report)
    return {'status': 'unknown' if unknown else 'reported',
            'data': reports if multiscan else reports[0]}


def query_report(*, api_key: str, sha256: str, multiscan: bool = False) -> dict:
    """一次调用只请求一份报告。reported 表示有报告，不表示安全。"""
    if (not isinstance(api_key, str) or not re.fullmatch(r'[!-~]{1,1024}', api_key)
            or not isinstance(sha256, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', sha256)
            or type(multiscan) is not bool):
        return {'status': 'invalid_input'}
    digest = sha256.lower()
    path = '/api/v1/file/multiscan/report' if multiscan else '/api/v1/file/report'
    headers = {'X-API-Key': api_key, 'Content-Type': 'application/json'}
    try:
        # HTTPSConnection 默认验证证书，不自动跟随重定向。
        with closing(http.client.HTTPSConnection('virus.cverc.org.cn', timeout=5)) as conn:
            conn.set_debuglevel(0)
            conn.request('POST', path, body=json.dumps({'hash': digest}), headers=headers)
            with conn.getresponse() as response:
                if response.status != 200:
                    return {'status': 'http_error', 'http_status': response.status}
                body = response.read(_MAX_BYTES + 1)
                if len(body) > _MAX_BYTES:
                    return {'status': 'too_large'}
                return _parse(body, digest, multiscan, api_key)
    except (socket.timeout, TimeoutError):
        return {'status': 'timeout'}
    except (OSError, http.client.HTTPException):
        return {'status': 'network_error'}
    except (ValueError, RecursionError):
        return {'status': 'invalid_response'}
