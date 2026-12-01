"""归档备用副本：校验读、可中断修复与重开恢复的中文走查。"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from replica_support import RecordingBackup, workspace_logical_bytes  # noqa: E402
from tail import ArchiveReplica, ReplicaError, scan_coverage  # noqa: E402

PROJECT = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(PROJECT, 'replica_worker.py')
KIB = 1024


def digests_for(blob, block_size):
    return tuple(
        hashlib.sha256(blob[i * block_size:(i + 1) * block_size]).hexdigest()
        for i in range((len(blob) + block_size - 1) // block_size))


def damage(path, offset):
    with open(path, 'r+b') as handle:
        handle.seek(offset)
        current = handle.read(1)
        handle.seek(offset)
        handle.write(bytes((current[0] ^ 0xFF,)))


def scenario_one():
    print('== 场景一：短尾块、回退读取与整批修复 ==')
    block_size = 4 * KIB
    line = b'INFO\tsealed line\n'           # 17 字节整行
    blob = line * 500                       # 8500 字节 -> 块 0/1 整长，块 2 短尾
    size = len(blob)
    digests = digests_for(blob, block_size)
    damage_one = block_size + 200
    damage_two = 2 * block_size + 10

    with tempfile.TemporaryDirectory() as tmp:
        local = os.path.join(tmp, 'archive.log')
        with open(local, 'wb') as handle:
            handle.write(blob)
        damage(local, damage_one)
        damage(local, damage_two)
        workspace = os.path.join(tmp, 'workspace')
        os.mkdir(workspace)
        backup = RecordingBackup(blob, block_size)

        with ArchiveReplica(local, workspace=workspace, size=size,
                            block_size=block_size, digests=digests,
                            read_backup=backup) as replica:
            slice_ = replica.read_at(0, block_size + 4)
            print('跨块切片正确:', slice_ == blob[:block_size + 4])
            print('实际备用请求(整块):', backup.requests)
            print('本地坏区(回退后不变):', replica.local_damage())

            # 同长但摘要错误的备用块：拒绝整次读取，不给健康前缀。
            backup.corrupt_blocks = {1}
            try:
                replica.read_at(0, block_size + 4)
            except ReplicaError as error:
                print('错误摘要备用块 -> reason=%s block=%s'
                      % (error.reason, error.block))
            backup.corrupt_blocks = set()

            # 备用只能给块 1、给不了短尾块 2。
            backup.fail_blocks = {2}
            print('小片段仍可读:',
                  replica.read_at(block_size, 8)
                  == blob[block_size:block_size + 8])
            try:
                replica.repair((1, 2))
            except ReplicaError as error:
                print('整批修复被拒 -> reason=%s block=%s（不半提交）'
                      % (error.reason, error.block))

        # 断开备用副本重开：两个坏块都仍不可读。
        replica = ArchiveReplica(local, workspace=workspace, size=size,
                                 block_size=block_size, digests=digests)
        with replica:
            print('断开备用后的本地坏区:', replica.local_damage())
            try:
                replica.read_at(block_size, 8)
            except ReplicaError as error:
                print('断开后读取坏块 -> reason=%s block=%s'
                      % (error.reason, error.block))
        replica.close()

        # 备用修正后重试，整批提交。
        backup.fail_blocks = set()
        requests_before = len(backup.requests)
        replica = ArchiveReplica(local, workspace=workspace, size=size,
                                 block_size=block_size, digests=digests,
                                 read_backup=backup)
        with replica:
            repaired = replica.repair((1, 2))
            print('重试实际修复块:', repaired)
            print('本批备用请求块:',
                  backup.requested_blocks[requests_before:])
        replica.close()

        replica = ArchiveReplica(local, workspace=workspace, size=size,
                                 block_size=block_size, digests=digests)
        with replica:
            whole = b''.join(
                replica.read_at(offset, min(65536, size - offset))
                for offset in range(0, size, 65536))
            print('断开备用重开整档一致:', whole == blob)
            print('本地坏区:', replica.local_damage())
            unknown = scan_coverage(replica.read_at, size=size,
                                    damaged=replica.local_damage())
            print('scan_coverage 未知区:', unknown)
            before = len(backup.requests)
            print('重复修复健康块返回:', replica.repair((1, 2)),
                  ' 备用请求增量:', len(backup.requests) - before)
        replica.close()
        print('工作区逻辑用量: %d 字节' % workspace_logical_bytes(workspace))


def scenario_two():
    print()
    print('== 场景二：before_commit 硬退出、无备用恢复与用量上限 ==')
    block_size = 64 * KIB
    size = 500 * KIB + 123
    blob = bytes((i % 251 for i in range(size)))
    digests = digests_for(blob, block_size)
    bad_blocks = (3, 6)

    with tempfile.TemporaryDirectory() as tmp:
        local = os.path.join(tmp, 'archive.log')
        with open(local, 'wb') as handle:
            handle.write(blob)
        for block in (1,) + bad_blocks:
            damage(local, block * block_size + 7)
        workspace = os.path.join(tmp, 'workspace')
        os.mkdir(workspace)
        manifest = os.path.join(tmp, 'manifest.json')
        with open(manifest, 'w', encoding='utf-8') as handle:
            json.dump({'blob': base64.b64encode(blob).decode('ascii'),
                       'block_size': block_size,
                       'digests': list(digests)}, handle)
        backup = RecordingBackup(blob, block_size)

        # 先正常提交一个小修复。
        with ArchiveReplica(local, workspace=workspace, size=size,
                            block_size=block_size, digests=digests,
                            read_backup=backup) as replica:
            print('先前修复块:', replica.repair((1,)))
        steady = workspace_logical_bytes(workspace)

        # 子进程在 before_commit 内 os._exit，跳过一切清理。
        subprocess.run([sys.executable, '-I', WORKER, 'crash-before-commit',
                        manifest, local, workspace,
                        *(str(b) for b in bad_blocks)], check=True)
        prepared = workspace_logical_bytes(workspace)
        ceiling = 3 * block_size + 64 * KIB
        print('硬退出时工作区用量: %d 字节（上限 %d，满足: %s）'
              % (prepared, ceiling, prepared <= ceiling))

        # 父进程不接备用副本重开：失败批回滚，旧修复保留。
        replica = ArchiveReplica(local, workspace=workspace, size=size,
                                 block_size=block_size, digests=digests)
        with replica:
            print('恢复后本地坏区:', replica.local_damage())
            readable = []
            for block in range(len(digests)):
                try:
                    replica.read_at(block * block_size, 1)
                    readable.append(block)
                except ReplicaError:
                    pass
            print('无备用重开可读块数: %d/%d（坏块 %s 仍不可读）'
                  % (len(readable), len(digests), bad_blocks))
        replica.close()
        rolled = workspace_logical_bytes(workspace)
        print('回滚后工作区用量: %d 字节（仅留早先修复 + 元数据）' % rolled)

        # 重试整批成功，子进程 repair 返回后立即硬退出。
        result = subprocess.run(
            [sys.executable, '-I', WORKER, 'exit-after-commit',
             manifest, local, workspace,
             *(str(b) for b in bad_blocks)],
            stdout=subprocess.PIPE, check=True)
        print('子进程:', result.stdout.decode().strip())

        replica = ArchiveReplica(local, workspace=workspace, size=size,
                                 block_size=block_size, digests=digests)
        with replica:
            print('再次无备用重开本地坏区:', replica.local_damage())
            for block in bad_blocks:
                offset = block * block_size
                assert replica.read_at(offset, 16) == blob[offset:offset + 16]
            print('坏块 %s 断开备用后均可读' % (bad_blocks,))
        replica.close()
        print('最终工作区逻辑用量: %d 字节（稳态 %d，差额来自元数据）'
              % (workspace_logical_bytes(workspace), steady))


if __name__ == '__main__':
    scenario_one()
    scenario_two()
    print()
    print('OK: 回退读取不改本地覆盖；修复经整批校验与提交后才在断开备用时可读。')
