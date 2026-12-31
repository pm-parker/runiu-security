"""Request-local English presentation. Never translate stored tasks, history or input data."""
import re


def wants_english(header):
    best = 0.0
    english = False
    for entry in (header or '').lower().split(','):
        match = re.fullmatch(r'(en|zh)(?:-[a-z0-9]{1,8})*(?:\s*;\s*q\s*=\s*(0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?))?', entry.strip())
        if match:
            quality = float(match[2] or 1)
            if quality > best:  # first supported language wins ties
                best = quality
                english = match[1] == 'en'
    return english


_MESSAGES = {
    '资源不存在': 'Resource not found',
    '分页游标无效': 'Invalid pagination cursor',
    '同一幂等键不能用于不同的请求内容': 'The same idempotency key cannot be used for different requests',
    '目录不存在或未授权': 'Directory not found or not authorized',
    '目录不在授权范围内': 'Directory outside the authorized scope',
    '文件不在授权范围内': 'File outside the authorized scope',
    '缺少 path': 'Missing path',
    '请指定要扫描的文件': 'Specify a file to scan',
    '未指定要扫描的文件': 'No file specified for scanning',
    '该文件在 NAS 上不存在（文件管理器传来的是本机路径？）': 'File not found on the NAS. Did the file manager send a local path?',
    '请选择目录': 'Select a directory',
    '未选择扫描目录': 'No scan directory selected',
    '没有可扫描的目录（未授权或存储卷未挂载）': 'No directories to scan. Check permissions and mounted volumes.',
    '没有可扫描的目录：请先在飞牛「应用中心 → Runiu Antivirus → 设置 → 应用访问权限」授权目录': 'No directories to scan. Grant access in fnOS App Center → Runiu Antivirus → Settings → App permissions.',
    '还没有飞牛授权目录。请先在飞牛「应用中心 → Runiu Antivirus → 设置 → 应用访问权限」中添加并设为读写': 'No authorized directories. Grant read/write access in fnOS App Center → Runiu Antivirus → Settings → App permissions.',
    'mode 必须是 quick | full | custom': 'mode must be quick | full | custom',
    'mode 必须是 quick/full/custom': 'mode must be quick/full/custom',
    'action 必须是 pause | resume | stop': 'action must be pause | resume | stop',
    'action 必须是 start/stop': 'action must be start/stop',
    '未知操作': 'Unknown action',
    '已有扫描任务在进行中': 'A scan is already in progress',
    '已有扫描在进行中': 'A scan is already in progress',
    '扫描任务不存在': 'Scan not found',
    '扫描任务不在活动队列': 'Scan is not in the active queue',
    '没有进行中的扫描': 'No scan in progress',
    '服务重启，任务被中断': 'Task interrupted by a service restart',
    '启动扫描失败': 'Failed to start scan',
    '引擎忙': 'Engine busy',
    '任务已结束': 'Task has ended',
    '任务已结束，无法暂停': 'Cannot pause a completed task',
    '任务已结束，无法继续': 'Cannot resume a completed task',
    '任务已结束，无法停止': 'Cannot stop a completed task',
    '病毒库/规则更新中，完成后再开始扫描': 'Wait for definition and rule updates to finish before scanning',
    '所有检测引擎均已关闭，请在「设置」里至少开启一个': 'All engines are disabled. Enable at least one in Settings.',
    'Kaspersky 尚未部署完成，暂不能单独承担扫描；请等待部署完成或先开启 ClamAV / YARA-X': 'Kaspersky is not ready to scan on its own. Wait for deployment or enable ClamAV / YARA-X.',
    'Kaspersky 需先同意最终用户许可协议、隐私政策与 KSN 声明（设置 → Kaspersky Anti-Virus）': 'Accept the EULA, Privacy Policy and KSN Statement in Settings → Kaspersky Anti-Virus first.',
    'Kaspersky Anti-Virus 未开启，请先在设置中开启': 'Enable Kaspersky Anti-Virus in Settings first',
    '尚未授权目录': 'No authorized directories',
    '防护与引擎均已关闭': 'Protection and all engines are disabled',
    '请检查授权目录': 'Check authorized directories',
    '没有可用引擎': 'No engines available',
    '落地监控已关闭': 'File monitoring is disabled',
    '落地监控已在设置里关闭': 'File monitoring is disabled in Settings',
    '未取得监控目录的注册状态': 'Directory monitoring registration status is unavailable',
    '监控未完整覆盖已启用目录': 'Not all enabled directories are fully monitored',
    '防护正常': 'Protection is active',
    '监控进程已退出': 'Monitor exited',
    '监控进程已退出，等待重试': 'Monitor exited. Waiting to retry.',
    '监控进程反复退出，已暂停自动重启': 'Monitor exited repeatedly. Automatic restart paused.',
    '没有已授权的监控目录，请先在飞牛「应用设置 → 授权目录」里添加': 'Add a directory in fnOS App settings → Authorized directories first.',
    '该目录已在监控中': 'Directory already monitored',
    '监控目录不存在': 'Monitored directory not found',
    'directoryId 必填': 'directoryId is required',
    'enabled 必填': 'enabled is required',
    '计划不存在': 'Schedule not found',
    'mode 非法': 'Invalid mode',
    'frequency 必须是 daily | weekly': 'frequency must be daily | weekly',
    'time 必须是合法的 HH:MM（00:00–23:59）': 'time must be in HH:MM format (00:00–23:59)',
    '每周计划必须指定 weekday（0=周日…6=周六）': 'Weekly schedules require weekday (0=Sunday to 6=Saturday)',
    '新建计划必须命名': 'New schedules require a name',
    '检出不存在': 'Detection not found',
    '检出已变化，请刷新后核查': 'Detection changed. Refresh and verify it.',
    '检出记录缺少文件路径': 'Detection has no file path',
    '找不到唯一且已授权的待处置检出，请重新扫描': 'Cannot identify a unique authorized pending detection. Scan again.',
    '该检出已隔离': 'Detection already quarantined',
    '该检出已处置': 'Detection already handled',
    '无权处置该文件': 'Not authorized to act on this file',
    '无权处置该检出': 'Not authorized to act on this detection',
    '该检出没有可用的文件哈希，无法信任': 'Cannot trust this detection without a file hash',
    'action 必须是 quarantine | ignore': 'action must be quarantine | ignore',
    'ids 不能省略：必须提交用户确认过的检出 id 列表（UX-01 锁定对象与范围）': 'ids is required. Submit only the detection IDs confirmed by the user (UX-01).',
    'ids 必须是非空字符串数组': 'ids must be a nonempty array of strings',
    '隔离项不存在': 'Quarantine item not found',
    '恢复目标不在授权范围内': 'Restore destination outside the authorized scope',
    'action 必须是 restore | delete': 'action must be restore | delete',
    'confirmName 与文件名不一致，拒绝删除': 'Deletion refused: confirmName does not match the file name',
    '隔离失败，请核查文件或重新扫描': 'Quarantine failed. Check the file or scan again.',
    '文件已不存在': 'File no longer exists',
    '文件已不存在（可能已被移动或删除）': 'File no longer exists. It may have been moved or deleted.',
    '无法核对文件，请重新扫描': 'Unable to verify the file. Scan again.',
    '文件已在隔离区中': 'File already in quarantine',
    '源文件不在授权范围内或为链接': 'Source file is outside the authorized scope or is a link',
    '该文件不在隔离区内': 'File is not in quarantine',
    '不是隔离文件': 'Not a quarantined file',
    '目标已存在，未覆盖': 'Destination exists and was not overwritten',
    '彻底删除需要二次确认': 'Permanent deletion requires a second confirmation',
    '无法保存设置': 'Unable to save settings',
    'thirdPartySigs 必须是字符串数组': 'thirdPartySigs must be an array of strings',
    '未知的第三方库 id': 'Unknown third-party database ID',
    'maxFileMiB 范围 1–4096': 'maxFileMiB must be between 1 and 4096',
    'clamavIdleMinutes 范围 0–1440': 'clamavIdleMinutes must be between 0 and 1440',
    '关闭全部引擎需要确认（confirmDisableAll=true）': 'Disabling all engines requires confirmation (confirmDisableAll=true)',
    'sha256 必须是 64 位十六进制': 'sha256 must contain 64 hexadecimal digits',
    '无权信任该路径': 'Not authorized to trust this path',
    '该条目不存在': 'Entry not found',
    'API Key 格式不正确': 'Invalid API key format',
    '同意前请先填写 API Key': 'Enter an API key before giving consent',
    '无权查看该检出': 'Not authorized to view this detection',
    '该检出记录没有可用的 SHA-256（旧版本记录或文件已变更），请在设置页用哈希自检或升级后重新扫描': 'No usable SHA-256 for this detection (old record or changed file). Check the hash in Settings or scan again after upgrading.',
    '请先在设置中同意把文件哈希发往 CVAP 平台': 'First consent to sending file hashes to CVAP in Settings',
    '请先在设置中填写 CVAP API Key': 'Enter the CVAP API key in Settings first',
    '已有安装任务在进行': 'Installation already in progress',
    '安装任务不存在': 'Installation job not found',
    '更新器忙，请稍后重试': 'Updater busy. Try again later.',
    '扫描进行中，完成后再更新': 'Wait for the scan to finish before updating',
    '没有引擎完成更新或确认已是最新': 'No engine finished updating or confirmed it was up to date',
    '已开始检查更新': 'Checking for updates',
    '已开始更新': 'Update started',
    '已停止': 'Stopped',
    '更新已在进行中': 'Update already in progress',
    '病毒库更新已在进行中': 'Definition update already in progress',
    '正在检查…': 'Checking…',
    '正在检查 Kaspersky 更新…': 'Checking for Kaspersky updates…',
    '正在连接病毒库服务器…': 'Connecting to the definitions server…',
    '正在查询 yara-forge 最新版本…': 'Checking the latest yara-forge version…',
    'Kaspersky 尚未部署完成，请到设置页完成部署': 'Finish deploying Kaspersky in Settings',
    'ClamAV 引擎未安装': 'ClamAV is not installed',
    'YARA-X 引擎未安装': 'YARA-X is not installed',
    'YARA-X 引擎已关闭，请先在「设置」里开启': 'Enable YARA-X in Settings first',
    '引擎已关闭，跳过': 'Skipped: engine disabled',
    '当前已是最新版本': 'Already up to date',
    '已是最新版本': 'Already up to date',
    '更新失败': 'Update failed',
    '实时 ClamAV 未完成，请补查': 'Real-time ClamAV scan incomplete. Scan again.',
    '无法确认扫描文件身份，请补查': 'Cannot verify the scanned file identity. Scan again.',
    'ClamAV 引擎未安装（应用包内缺少 clamd/freshclam）': 'ClamAV not installed (missing clamd/freshclam)',
    'YARA-X 引擎未安装（应用包内缺少 yr）': 'YARA-X not installed (missing yr)',
    '病毒库未下载：请先在「病毒库」页更新': 'Download virus definitions on the Definitions page first',
    'YARA 规则未下载：请先在「病毒库」页更新': 'Download YARA rules on the Definitions page first',
    '处置尚未对账，请勿重复操作文件': 'Action pending verification. Do not repeat the file operation.',
    '关联不唯一或处置尚未对账，未重复操作文件': 'Ambiguous match or action pending verification. File operation not repeated.',
}

_PREFIXES = {
    '以下目录不在飞牛授权给本应用的范围内：': 'Directories outside the scope authorized by fnOS: ',
    '该隔离项缺少元数据，无法确定原始位置。请在请求里带 orig（目标路径）确认后恢复；反推位置：': 'Missing metadata. Confirm the restore destination with orig. Inferred path: ',
    '原位置已存在同名文件，为避免覆盖用户文件，请先处理后重试：': 'Resolve the file name conflict before retrying to avoid overwriting: ',
    'ClamAV 重载失败：': 'ClamAV reload failed: ',
    'ClamAV 启动失败：': 'ClamAV startup failed: ',
    '无法启动监控进程：': 'Failed to start monitor: ',
    '更新失败：': 'Update failed: ',
    '已更新：': 'Updated: ',
}

_TEMPLATES = (
    (r'(\w+) 必须是布尔值', '{} must be a boolean'),
    (r'(\d+) 项威胁待处置', 'Threats awaiting action: {}'),
    (r'筛选结果 (\d+) 项超过单次上限 (\d+)，请缩小筛选范围', '{} results exceed the limit of {}. Narrow the filter.'),
    (r'实时 YARA 有 (\d+) 个文件未完成；请在引擎恢复后对失败清单中的目录执行自定义扫描', 'Real-time YARA scan incomplete for {} files. Run a custom scan on the listed directories once the engine recovers.'),
    (r'Kaspersky 补扫跳过 (\d+) 个大目录（> (\d+) 个文件落地），请对这些目录执行自定义扫描', 'Kaspersky skipped {} large directories (over {} new files). Run a custom scan on those directories.'),
    (r'已是最新版本（(.+)）', 'Already up to date ({})'),
    (r'规则已更新到 (.+)（(\d+) 条）', 'Rules updated to {} ({} rules)'),
    (r'已更新到 (.+)（(\d+) 条规则）', 'Updated to {} ({} rules)'),
    (r'已更新到 (.+)', 'Updated to {}'),
)


def message(value):
    if not isinstance(value, str) or not value or value.isascii():
        return value
    if value in _MESSAGES:
        return _MESSAGES[value]
    if value.startswith('落地监控未运行：'):
        reason = value.split('：', 1)[1]
        return 'File monitoring is not running: ' + _MESSAGES.get(reason, reason)
    for prefix, text in _PREFIXES.items():
        if value.startswith(prefix):
            return text + value[len(prefix):]
    for pattern, text in _TEMPLATES:
        match = re.fullmatch(pattern, value)
        if match:
            return text.format(*match.groups())
    return value


def _current(value):
    # These fields also carry absolute file paths. Only engine-generated markers qualify.
    if not isinstance(value, str) or value.startswith('/'):
        return value
    for prefix, text in (('正在遍历 ', 'Traversing '), ('正在统计 ', 'Counting files in ')):
        if value.startswith(prefix + '/'):
            return text + value[len(prefix):]
    match = re.fullmatch(r'卡巴斯基引擎目录扫描（候选 (\d+) 个文件）…', value)
    if match:
        return 'Kaspersky directory scan ({} candidate files)…'.format(match[1])
    match = re.fullmatch(r'YARA-X 批量扫描 (\d+) 个文件…', value)
    return 'YARA-X batch scan ({} files)…'.format(match[1]) if match else value


def update_summary(value):
    if not isinstance(value, str):
        return value
    parts = []
    engines = r'((?:ClamAV|YARA-X|Kaspersky)(?:、(?:ClamAV|YARA-X|Kaspersky))*)'
    for part in value.split('；'):
        for pattern, label in (('已更新 ' + engines, 'Updated'), (engines + ' 已是最新', 'Up to date'),
                               (engines + ' 更新失败', 'Update failed')):
            match = re.fullmatch(pattern, part)
            if match:
                parts.append(label + ': ' + match[1].replace('、', ', '))
                break
        else:
            if part != '当前已是最新版本':
                return message(value)
            parts.append(message(part))
    return '; '.join(parts)


def _fields(obj, **converters):
    if not isinstance(obj, dict):
        return obj
    out = obj.copy()
    for key, convert in converters.items():
        if key in obj:
            out[key] = convert(obj[key])
    return out


def _error(error):
    return _fields(error, message=message) if isinstance(error, dict) else message(error)


def _scan(scan):
    return _fields(scan, current=_current, currentFilePath=_current, error=_error,
                   yara_unavailable=message, av=lambda av: _fields(av, reason=message))


def _update(update):
    def engines(items):
        return {k: _fields(v, message=message) for k, v in items.items()} if isinstance(items, dict) else items
    return _fields(update, summary=update_summary, engines=engines)


def _history_entry(entry):
    if not isinstance(entry, dict) or entry.get('kind') == 'finding':
        return entry
    if entry.get('kind') == 'update_all':
        return _fields(entry, summary=update_summary)
    if entry.get('kind') == 'schedule_skipped':
        return _fields(entry, reason=message)
    return _fields(entry, message=message, error=_error)


def english_response(path, obj):
    """Copy only declared presentation slots; no traversal of arbitrary response data."""
    if not isinstance(obj, dict):
        return obj
    out = _fields(obj, error=_error, message=message)
    if path == '/api/v1/overview':
        return _fields(out, healthReason=message)
    if path == '/api/scan/status':
        return _scan(out)
    if path == '/api/scan/start':
        return _fields(out, scan=_scan)
    if path == '/api/update/status':
        return _update(out)
    if path.startswith('/api/update/'):
        return _fields(out, update=_update)
    if path == '/api/status':
        return _fields(out, watch=lambda w: _fields(w, last_exit_reason=message),
                       av=lambda av: _fields(av, unavailable_reason=message),
                       yara=lambda ya: _fields(ya, unavailable_reason=message))
    if path == '/api/watcher':
        return _fields(out, watcher=lambda w: _fields(w, last_exit_reason=message))
    if path.startswith('/api/v1/detections'):
        out = _fields(out, failed=lambda rows: [_fields(row, message=message) for row in rows])
    row = {
        '/api/v1/scans': _scan,
        '/api/v1/detections': lambda d: _fields(d, quarantineError=_error),
        '/api/v1/schedules': lambda s: _fields(s, lastRun=lambda run: _fields(run, reason=message)),
        '/api/v1/activities': lambda a: (a if a.get('kind') == 'detection' else _fields(a, summary=message)),
        '/api/history': _history_entry,
    }.get(path)
    if row and isinstance(out.get('items'), list):
        out['items'] = [row(item) for item in out['items']]
    if path == '/api/v1/scans' or path.startswith('/api/v1/scans/') or path.endswith('/run'):
        return _scan(out)
    if path.startswith('/api/v1/detections/'):
        return _fields(out, quarantineError=_error)
    return out
