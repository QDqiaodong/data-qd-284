"""测试/演示替身：以本地目录实现的持久接收端。

接收端自行管理持久状态；本替身把未公开暂存对象放在 staged/、公开归档放在
published/，逐字节落盘并校验大小与摘要。所有对外动作（stage/publish）都会
追加到 calls.log，便于跨进程核对真实发布次数。故障通过 fault 控制文件注入，
可以模拟“动作实际生效但回执丢失”：先完成落盘与公开，再在返回前抛 OSError。
"""
import hashlib
import json
import os
import tempfile


class DirectoryReceiver:
    """满足中继所需四项能力的本地目录接收端。"""

    def __init__(self, root, *, fault_path=None):
        self._root = os.fspath(root)
        self._staged = os.path.join(self._root, 'staged')
        self._published = os.path.join(self._root, 'published')
        os.makedirs(self._staged, exist_ok=True)
        os.makedirs(self._published, exist_ok=True)
        self._fault_path = fault_path
        self._calls = os.path.join(self._root, 'calls.log')

    # -- 故障注入：控制文件每次调用时重新读取，便于跨进程切换 -----------

    def _fault(self, action, generation):
        if self._fault_path is None or not os.path.exists(self._fault_path):
            return None
        try:
            with open(self._fault_path, 'r', encoding='utf-8') as handle:
                payload = json.load(handle)
        except (OSError, ValueError):
            return None
        for rule in payload.get('faults', ()):
            if rule.get('action') != action:
                continue
            if 'generation' in rule and rule['generation'] != generation:
                continue
            return rule

    def _log_call(self, action, generation, size, digest, note=''):
        line = '%s\t%s\t%s\t%s\t%s\n' % (
            action, generation, size, digest, note)
        with open(self._calls, 'a', encoding='utf-8') as handle:
            handle.write(line)

    def call_log(self):
        if not os.path.exists(self._calls):
            return []
        with open(self._calls, 'r', encoding='utf-8') as handle:
            rows = []
            for line in handle:
                parts = line.rstrip('\n').split('\t')
                rows.append(tuple(parts))
            return rows

    def publish_calls(self):
        return tuple(row for row in self.call_log() if row[0] == 'publish')

    def stage_calls(self):
        return tuple(row for row in self.call_log() if row[0] == 'stage')

    # -- 接收端协议四项能力 ----------------------------------------------

    def staged(self, generation):
        fault = self._fault('staged', generation)
        if fault is not None:
            raise OSError('injected staged failure for %d' % generation)
        public = self._identity(self._published, generation)
        if public is not None:
            return public
        return self._identity(self._staged, generation)

    def stage(self, generation, size, sha256, read_at):
        target = os.path.join(self._staged, str(generation))
        tmp_fd, tmp_path = tempfile.mkstemp(prefix='.stage-',
                                            dir=self._staged)
        hasher = hashlib.sha256()
        written = 0
        try:
            position = 0
            while position < size:
                count = min(65536, size - position)
                chunk = read_at(position, count)
                if not isinstance(chunk, bytes) or len(chunk) != count:
                    raise OSError('read_at broke its length contract')
                os.write(tmp_fd, chunk)
                hasher.update(chunk)
                written += count
                position += count
            if written != size or hasher.hexdigest() != sha256:
                raise OSError('stage verification failed for %d' % generation)
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)
        fault = self._fault('stage', generation)
        # 先落盘，再按故障策略决定是否把对象保留下来后丢失回执。
        if fault is None:
            os.replace(tmp_path, target)
            self._fsync(self._staged)
            self._log_call('stage', generation, size, sha256)
            return
        mode = fault.get('mode', 'before_effect')
        if mode == 'after_effect':
            # 动作实际生效，但调用方只看到 OSError：回执丢失。
            os.replace(tmp_path, target)
            self._fsync(self._staged)
            self._log_call('stage', generation, size, sha256,
                           note='receipt_lost')
            raise OSError('injected stage receipt loss for %d' % generation)
        os.unlink(tmp_path)
        raise OSError('injected stage failure for %d' % generation)

    def published(self):
        result = {}
        for name in os.listdir(self._published):
            if not name.isdigit():
                continue
            identity = self._identity(self._published, int(name))
            if identity is not None:
                result[int(name)] = identity
        return result

    def publish(self, generation, size, sha256):
        source = os.path.join(self._staged, str(generation))
        staged = self._identity(self._staged, generation)
        target = os.path.join(self._published, str(generation))
        if os.path.exists(target):
            # 对已公开代次再次 publish 仍记一次多余的对外动作。
            self._log_call('publish', generation, size, sha256,
                           note='already_public')
        if staged != (size, sha256):
            raise OSError('no complete staged object matching %d' % generation)
        tmp_path = target + '.tmp'
        with open(source, 'rb') as src, open(tmp_path, 'wb') as dst:
            data = src.read()
            dst.write(data)
            dst.flush()
            os.fsync(dst.fileno())
        fault = self._fault('publish', generation)
        if fault is None:
            os.replace(tmp_path, target)
            self._fsync(self._published)
            self._log_call('publish', generation, size, sha256)
            return
        mode = fault.get('mode', 'before_effect')
        if mode == 'after_effect':
            # 实际公开并持久保留，回执却丢失。
            os.replace(tmp_path, target)
            self._fsync(self._published)
            self._log_call('publish', generation, size, sha256,
                           note='receipt_lost')
            raise OSError('injected publish receipt loss for %d' % generation)
        os.unlink(tmp_path)
        raise OSError('injected publish failure for %d' % generation)

    # -- 辅助读取 ---------------------------------------------------------

    def read_published(self, generation):
        path = os.path.join(self._published, str(generation))
        with open(path, 'rb') as handle:
            return handle.read()

    @staticmethod
    def _fsync(directory):
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _identity(directory, generation):
        path = os.path.join(directory, str(generation))
        if not os.path.isfile(path):
            return None
        hasher = hashlib.sha256()
        size = 0
        with open(path, 'rb') as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                size += len(chunk)
        return size, hasher.hexdigest()


def workspace_logical_bytes(workspace):
    """工作区下所有普通文件的逻辑长度总和（含临时与元数据文件）。"""
    total = 0
    for root, _dirs, files in os.walk(workspace):
        for name in files:
            total += os.lstat(os.path.join(root, name)).st_size
    return total
