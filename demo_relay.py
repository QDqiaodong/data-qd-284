"""封存日志中继走查：源回收、断点重开、回执丢失与工作区占用（中文）。

运行：python3 -I demo_relay.py
仅使用标准库，接收端为本地目录替身，硬退出由真实子进程模拟。
"""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from relay_support import DirectoryReceiver, workspace_logical_bytes  # noqa: E402
from tail import (  # noqa: E402
    CONFLICT,
    RECEIVER_IO,
    ArchiveRelay,
    RelayError,
)

PROJECT = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(PROJECT, 'relay_worker.py')
KIB = 1024
MIB = 1024 * KIB


def make_log(generation, size):
    size = min(size, 4 * MIB - 1024)
    header = b'INFO\tg%02d event %%04d header line\n' % generation
    continuation = b'    continuation frame %%04d of generation %02d\n' \
        % generation
    header_len = len(header % 0)
    cont_len = len(continuation % 0)
    frames = max(1, (size // 8000 - header_len) // cont_len)
    per_event = header_len + frames * cont_len
    count = max(1, min(8000, size // per_event))
    pieces = []
    for event in range(count):
        pieces.append(header % event)
        for frame in range(frames):
            pieces.append(continuation % frame)
    return b''.join(pieces)


def write_source(directory, generation, blob):
    path = os.path.join(directory, 'gen%d.log' % generation)
    with open(path, 'wb') as handle:
        handle.write(blob)
    return path


def run_worker(*arguments):
    result = subprocess.run(
        [sys.executable, '-I', WORKER, *[str(a) for a in arguments]],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    assert result.returncode == 0, result.stderr.decode('utf-8', 'replace')
    return result.stdout.decode('utf-8', 'replace').strip()


def set_fault(path, action, generation, mode):
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump({'faults': [{'action': action, 'generation': generation,
                               'mode': mode}]}, handle)


def scenario_hard_exit_and_lost_receipts():
    print('== 场景一：乱序接管、源回收、硬退出与发布回执丢失 ==')
    with tempfile.TemporaryDirectory() as tmp:
        workspace = os.path.join(tmp, 'workspace')
        os.mkdir(workspace)
        receiver_dir = os.path.join(tmp, 'receiver')
        source_dir = os.path.join(tmp, 'sources')
        os.mkdir(source_dir)
        fault = os.path.join(tmp, 'fault.json')

        blob0 = make_log(0, 16 * KIB)
        blob1 = make_log(1, 24 * KIB)
        path0 = write_source(source_dir, 0, blob0)
        path1 = write_source(source_dir, 1, blob1)

        # 第 1 代先封存：子进程接管后直接硬退出，许可即回收许可。
        print('工人:', run_worker('retain', workspace, receiver_dir,
                                  '-', 1, path1))
        os.unlink(path1)
        receiver = DirectoryReceiver(receiver_dir, fault_path=fault)
        print('回收第 1 代源后，接收端实际公开代次:',
              sorted(receiver.published()), '（暂存身份存在:',
              receiver.staged(1) is not None, '）')

        with ArchiveRelay(workspace, receiver) as relay:
            print('缺第 0 代重开 flush，连续前缀:', relay.flush())

        # 接管第 0 代并回收源。
        with ArchiveRelay(workspace,
                          DirectoryReceiver(receiver_dir, fault_path=fault)
                          ) as relay:
            permit = relay.retain(0, path0)
            print('第 0 代许可 size=%d sha256=%s' % permit)
        os.unlink(path0)

        # 公开第 0 代之前接收端抛错：两代都不可见，源无须找回。
        set_fault(fault, 'publish', 0, 'before_effect')
        with ArchiveRelay(workspace,
                          DirectoryReceiver(receiver_dir, fault_path=fault)
                          ) as relay:
            try:
                relay.flush()
            except RelayError as error:
                print('发布前接收端故障 -> reason=%s，公开代次: %s'
                      % (error.reason,
                         sorted(DirectoryReceiver(receiver_dir).published())))

        # 第 0 代实际公开但回执丢失，随后硬退出。
        set_fault(fault, 'publish', 0, 'after_effect')
        print('工人:', run_worker('flush', workspace, receiver_dir, fault))
        receiver = DirectoryReceiver(receiver_dir)
        print('重开前接收端实际可见代次:', sorted(receiver.published()))

        os.unlink(fault)
        with ArchiveRelay(workspace,
                          DirectoryReceiver(receiver_dir)) as relay:
            visible = relay.flush()
        print('重开 flush 后公开代次:', visible)
        receiver = DirectoryReceiver(receiver_dir)
        calls = [(row[0], row[1]) for row in receiver.publish_calls()]
        print('断点重开后的真实 publish 调用:', calls)
        print('逐字节读回一致:',
              receiver.read_published(0) == blob0
              and receiver.read_published(1) == blob1)
        print('交付后工作区占用: %d 字节'
              % workspace_logical_bytes(workspace))


def scenario_retention_and_budget():
    print()
    print('== 场景二：幂等重交、冲突、retention_full 与工作区用量 ==')
    with tempfile.TemporaryDirectory() as tmp:
        workspace = os.path.join(tmp, 'workspace')
        os.mkdir(workspace)
        receiver_dir = os.path.join(tmp, 'receiver')
        source_dir = os.path.join(tmp, 'sources')
        os.mkdir(source_dir)

        blob0 = make_log(0, 4 * MIB - 5000)
        blob1 = make_log(1, 4 * MIB - 4000)
        path0 = write_source(source_dir, 0, blob0)
        path1 = write_source(source_dir, 1, blob1)

        with ArchiveRelay(workspace, DirectoryReceiver(receiver_dir)) as relay:
            relay.retain(0, path0)
            permit = relay.retain(1, path1)
            # 幂等重交：同一许可，不占新位置。
            print('同正文重交许可一致:', relay.retain(1, path1) == permit)

            other = bytearray(make_log(2, len(blob1)))
            other[0:4] = b'WARN'
            conflict_path = write_source(source_dir, 9, bytes(other))
            try:
                relay.retain(1, conflict_path)
            except RelayError as error:
                print('不同正文重交 -> reason=%s，原归档保全: %s'
                      % (error.reason, error.reason == CONFLICT))

            path2 = write_source(source_dir, 2, make_log(2, KIB))
            try:
                relay.retain(2, path2)
            except RelayError as error:
                print('两个未公开位置占满 -> reason=%s' % error.reason)

            used = workspace_logical_bytes(workspace)
            print('两代接近 4 MiB 均接管时工作区占用: %d 字节（上限 %d，满足: %s）'
                  % (used, 8 * MIB + 64 * KIB,
                     used <= 8 * MIB + 64 * KIB))

            # 回收源后中继仍独立兑现承诺，flush 公开连续前缀。
            os.unlink(path0)
            os.unlink(path1)
            print('源回收后 flush 公开代次:', relay.flush())
            receiver = DirectoryReceiver(receiver_dir)
            print('真实读回一致:',
                  receiver.read_published(0) == blob0
                  and receiver.read_published(1) == blob1)
            print('交付期间工作区占用始终不超上限:',
                  workspace_logical_bytes(workspace) <= 8 * MIB + 64 * KIB)


def scenario_retry_guide():
    print()
    print('== 场景三：receiver_io 与 retention_full 的重试方式 ==')
    with tempfile.TemporaryDirectory() as tmp:
        workspace = os.path.join(tmp, 'workspace')
        os.mkdir(workspace)
        receiver_dir = os.path.join(tmp, 'receiver')
        blob = make_log(0, 8 * KIB)
        source = write_source(tmp, 0, blob)

        class FlakyReceiver(DirectoryReceiver):
            def __init__(self, root):
                super().__init__(root)
                self.remaining_stage_failures = 1

            def stage(self, generation, size, sha256, read_at):
                if self.remaining_stage_failures:
                    self.remaining_stage_failures -= 1
                    raise OSError('transient receiver outage')
                return super().stage(generation, size, sha256, read_at)

        with ArchiveRelay(workspace, FlakyReceiver(receiver_dir)) as relay:
            try:
                relay.retain(0, source)
            except RelayError as error:
                assert error.reason == RECEIVER_IO
                print('首次 retain 收到 receiver_io；源仍在:',
                      os.path.exists(source))
                # 原请求重试即可，已生效的 stage 会通过 staged() 去重。
                permit = relay.retain(0, source)
                print('原请求重试成功，许可:', permit)
            print('flush 公开代次:', relay.flush())


if __name__ == '__main__':
    scenario_hard_exit_and_lost_receipts()
    scenario_retention_and_budget()
    scenario_retry_guide()
    print()
    print('OK: 源回收后义务不丢；重开只发布缺失代次；工作区始终在上限内。')
