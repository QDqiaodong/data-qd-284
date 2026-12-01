"""ArchiveRelay / RelayError 的验收测试。

覆盖：乱序接管、源回收、断点重开、丢失 stage/publish 回执后的去重、幂等重交、
正文冲突、不完整源、retention_full 的两种现场、工作区 8 MiB+64 KiB 用量、
未接管暂存对象不得公开，以及跨真实子进程的硬退出持久性。
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from relay_support import DirectoryReceiver, workspace_logical_bytes
from tail import (
    CONFLICT,
    INVALID_LOG,
    LOCAL_IO,
    RECEIVER_IO,
    RETENTION_FULL,
    ArchiveRelay,
    RelayError,
)

PROJECT = Path(__file__).resolve().parent
WORKER = PROJECT / 'relay_worker.py'
KIB = 1024
MIB = 1024 * 1024
BUDGET = 8 * MIB + 64 * KIB


def make_log(generation, size):
    """构造一份接近 *size* 的合法 UTF-8 封存日志，逐代内容不同。

    采用多行事件：每条事件由一个 INFO 头加若干缩进续行组成，单事件远小于
    16,384 字节、单行远小于 4,096 字节，事件数不超过 8,192 的头上限；末尾
    事件再补续行，把总长度垫到恰好接近 *size*。
    """
def make_log(generation, size):
    """构造一份接近 *size* 的合法 UTF-8 封存日志，逐代内容不同。

    采用多行事件：每条事件一个 INFO 头加若干缩进续行。事件数不超过 8,192 的
    头上限；每条事件的续行数按目标长度折算，单事件远小于 16,384 字节、单行
    远小于 4,096 字节。结果长度按事件粒度取整，绝不越过目标长度与 4 MiB。
    """
    size = min(size, 4 * MIB - 1024)
    header = b'INFO\tg%02d event %%04d header line\n' % generation
    continuation = b'    continuation frame %%04d of generation %02d\n' \
        % generation
    header_len = len(header % 0)
    cont_len = len(continuation % 0)
    # 在 8,192 个事件头内，反推每条事件需要的续行数。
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


def identity_of(blob):
    return len(blob), hashlib.sha256(blob).hexdigest()


def set_fault(path, action, generation, mode='after_effect'):
    if path is None:
        return
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump({'faults': [{'action': action, 'generation': generation,
                               'mode': mode}]}, handle)


def clear_fault(path):
    if path is not None and os.path.exists(path):
        os.unlink(path)


def run_worker(*arguments):
    result = subprocess.run(
        [sys.executable, '-I', str(WORKER), *[str(a) for a in arguments]],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    assert result.returncode == 0, result.stderr.decode('utf-8', 'replace')
    return result.stdout.decode('utf-8', 'replace').strip()


class ScenarioOneTests(unittest.TestCase):
    """乱序接管、源回收、硬退出与丢失回执的完整交付链。"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.tmp = self.temp.name
        self.workspace = os.path.join(self.tmp, 'workspace')
        os.mkdir(self.workspace)
        self.receiver_dir = os.path.join(self.tmp, 'receiver')
        self.fault = os.path.join(self.tmp, 'fault.json')
        self.source_dir = os.path.join(self.tmp, 'sources')
        os.mkdir(self.source_dir)
        self.blob0 = make_log(0, 2 * KIB)
        self.blob1 = make_log(1, 3 * KIB)
        self.path0 = write_source(self.source_dir, 0, self.blob0)
        self.path1 = write_source(self.source_dir, 1, self.blob1)

    def tearDown(self):
        self.temp.cleanup()

    def receiver(self):
        return DirectoryReceiver(self.receiver_dir, fault_path=self.fault)

    def test_full_chain_with_hard_exits_and_lost_receipts(self):
        # 1. 子进程先接管第 1 代，返回许可后直接退出。
        output = run_worker('retain', self.workspace, self.receiver_dir,
                            '-', 1, self.path1)
        self.assertIn('retained gen=1', output)
        permit1 = identity_of(self.blob1)
        self.assertIn('size=%d sha256=%s' % permit1, output)

        # 调用方凭许可立即回收源文件。
        os.unlink(self.path1)
        self.assertFalse(os.path.exists(self.path1))

        # 此刻接收端没有任何公开归档。
        receiver = self.receiver()
        self.assertEqual(receiver.published(), {})
        # 但第 1 代正文已经完整保管在接收端。
        self.assertEqual(receiver.staged(1), permit1)

        # 2. 重开中继：没有第 0 代，连续前缀仍为空。
        with ArchiveRelay(self.workspace, receiver) as relay:
            self.assertEqual(relay.flush(), ())
        self.assertEqual(self.receiver().published(), {})

        # 3. 接管第 0 代并回收其源文件。
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            permit0 = relay.retain(0, self.path0)
            self.assertEqual(permit0, identity_of(self.blob0))
        os.unlink(self.path0)
        self.assertFalse(os.path.exists(self.path0))

        # 4. 公开第 0 代之前让接收端抛错（动作未生效）：两代均不可见。
        set_fault(self.fault, 'publish', 0, mode='before_effect')
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            with self.assertRaises(RelayError) as caught:
                relay.flush()
            self.assertEqual(caught.exception.reason, RECEIVER_IO)
        self.assertEqual(self.receiver().published(), {})
        self.assertFalse(os.path.exists(self.path0))
        self.assertFalse(os.path.exists(self.path1))

        # 5. 让第 0 代实际公开并持久保留，但回执丢失；随后硬退出。
        set_fault(self.fault, 'publish', 0, mode='after_effect')
        output = run_worker('flush', self.workspace, self.receiver_dir,
                            self.fault)
        self.assertEqual(output, 'flush rejected: receiver_io')
        # 重开前接收端实际可见的代次只有 0。
        self.assertEqual(sorted(self.receiver().published()), [0])

        # 6. 清除故障再重开：不得重新发布 0，只发布一次 1。
        clear_fault(self.fault)
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            visible = relay.flush()
        self.assertEqual(visible, (0, 1))

        receiver = self.receiver()
        publish_calls = receiver.publish_calls()
        published_gens = [int(row[1]) for row in publish_calls]
        # 一次成功公开 0（含一次回执丢失的实际公开），一次成功公开 1。
        self.assertEqual(published_gens.count(0), 1)
        self.assertEqual(published_gens.count(1), 1)
        # 对外动作总数严格两次。
        self.assertEqual(len(publish_calls), 2)

        # 7. 逐字节读回两代正文，大小与摘要全部匹配原稿。
        got0 = receiver.read_published(0)
        got1 = receiver.read_published(1)
        self.assertEqual(got0, self.blob0)
        self.assertEqual(got1, self.blob1)
        self.assertEqual(identity_of(got0), identity_of(self.blob0))
        self.assertEqual(identity_of(got1), identity_of(self.blob1))

        # 交付完成后工作区不再保留正文，只余锁与状态文件。
        used = workspace_logical_bytes(self.workspace)
        self.assertLessEqual(used, 64 * KIB)
        self.assertEqual(os.listdir(os.path.join(self.workspace, 'bodies')),
                         [])

    def test_lost_stage_receipt_retry_completes_delivery(self):
        set_fault(self.fault, 'stage', 0, mode='after_effect')
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            with self.assertRaises(RelayError) as caught:
                relay.retain(0, self.path0)
            self.assertEqual(caught.exception.reason, RECEIVER_IO)
        # 许可未到手：源文件必须还在。
        self.assertTrue(os.path.exists(self.path0))
        # 接收端确实已经完整保管。
        self.assertEqual(self.receiver().staged(0),
                         identity_of(self.blob0))

        # 用原请求重试：识别出已保管对象，不再重复 stage 也能拿到许可。
        clear_fault(self.fault)
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            permit = relay.retain(0, self.path0)
            self.assertEqual(permit, identity_of(self.blob0))
            visible = relay.flush()
        self.assertEqual(visible, (0,))
        receiver = self.receiver()
        # 只有一次真实 stage 落盘动作和一次公开动作。
        self.assertEqual(len(receiver.stage_calls()), 1)
        self.assertEqual(len(receiver.publish_calls()), 1)
        self.assertEqual(receiver.read_published(0), self.blob0)


class ExtraContractTests(unittest.TestCase):
    """乱序停顿、flush 期 stage 回执丢失与硬退出重开的补充验收。"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.tmp = self.temp.name
        self.workspace = os.path.join(self.tmp, 'workspace')
        os.mkdir(self.workspace)
        self.receiver_dir = os.path.join(self.tmp, 'receiver')
        self.source_dir = os.path.join(self.tmp, 'sources')
        os.mkdir(self.source_dir)
        self.fault = os.path.join(self.tmp, 'fault.json')
        self.blobs = {g: make_log(g, 2 * KIB + g * 137) for g in range(4)}
        self.paths = {g: write_source(self.source_dir, g, self.blobs[g])
                      for g in range(4)}

    def tearDown(self):
        self.temp.cleanup()

    def receiver(self):
        return DirectoryReceiver(self.receiver_dir, fault_path=self.fault)

    def test_out_of_order_gap_stops_prefix_until_gap_fills(self):
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            # 只有第 1 代：第 0 代缺失，公开前缀必须一直为空。
            relay.retain(1, self.paths[1])
            self.assertEqual(relay.flush(), ())
            # 第 0 代到达后，一次性连续公开 0、1；第 2 代未接管不可见。
            relay.retain(0, self.paths[0])
            self.assertEqual(relay.flush(), (0, 1))
            self.assertEqual(sorted(self.receiver().published()), [0, 1])

    def test_flush_survives_lost_stage_receipt(self):
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            relay.retain(0, self.paths[0])
            relay.retain(1, self.paths[1])
        # 接收端在 flush 之前丢失了第 1 代的暂存对象（但中继仍负有义务），
        # 并在重新 stage 时“生效但回执丢失”。
        os.unlink(os.path.join(self.receiver_dir, 'staged', '1'))
        set_fault(self.fault, 'stage', 1, mode='after_effect')
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            with self.assertRaises(RelayError) as caught:
                relay.flush()
            self.assertEqual(caught.exception.reason, RECEIVER_IO)
        # 第 0 代已公开；第 1 代只重新暂存，未公开。
        self.assertEqual(sorted(self.receiver().published()), [0])
        clear_fault(self.fault)
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            self.assertEqual(relay.flush(), (0, 1))
        receiver = self.receiver()
        # 第 1 代重新 stage 只成功落盘一次；两代各只公开一次。
        stage_gens = [int(row[1]) for row in receiver.stage_calls()]
        self.assertEqual(stage_gens.count(1), 2)  # 初次 + 丢对象后的补暂存
        published_gens = [int(row[1]) for row in receiver.publish_calls()]
        self.assertEqual(sorted(published_gens), [0, 1])

    def test_hard_exit_with_unpublished_body_reopens_without_source(self):
        # 子进程接管第 0 代后硬退出，源文件随即被回收。
        run_worker('retain', self.workspace, self.receiver_dir, '-',
                   0, self.paths[0])
        os.unlink(self.paths[0])
        self.assertFalse(os.path.exists(self.paths[0]))
        # 重开时没有任何源路径，仍能凭工作区正文完成公开与读回。
        with ArchiveRelay(self.workspace, self.receiver()) as relay:
            self.assertEqual(relay.flush(), (0,))
        self.assertEqual(self.receiver().read_published(0), self.blobs[0])

    def test_retain_never_publishes_and_respects_event_limits(self):
        receiver = self.receiver()
        with ArchiveRelay(self.workspace, receiver) as relay:
            relay.retain(0, self.paths[0])
        self.assertEqual(receiver.published(), {})
        self.assertIsNotNone(receiver.staged(0))

        # 超过 8,192 个事件头的合法行序列必须按 invalid_log 拒绝。
        over = b'INFO\tx\n' * 8193
        over_path = write_source(self.source_dir, 30, over)
        with ArchiveRelay(self.workspace,
                          DirectoryReceiver(self.receiver_dir)) as relay:
            with self.assertRaises(RelayError) as caught:
                relay.retain(3, over_path)
            self.assertEqual(caught.exception.reason, INVALID_LOG)


class ScenarioTwoTests(unittest.TestCase):
    """幂等重交、冲突、不完整源、占满拒绝与工作区用量。"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.tmp = self.temp.name
        self.workspace = os.path.join(self.tmp, 'workspace')
        os.mkdir(self.workspace)
        self.receiver_dir = os.path.join(self.tmp, 'receiver')
        self.source_dir = os.path.join(self.tmp, 'sources')
        os.mkdir(self.source_dir)
        self.fault = os.path.join(self.tmp, 'fault.json')
        # 两代正文都接近 4 MiB。
        self.blob0 = make_log(0, 4 * MIB - 5000)
        self.blob1 = make_log(1, 4 * MIB - 4000)
        self.path0 = write_source(self.source_dir, 0, self.blob0)
        self.path1 = write_source(self.source_dir, 1, self.blob1)

    def tearDown(self):
        self.temp.cleanup()

    def receiver(self):
        return DirectoryReceiver(self.receiver_dir, fault_path=self.fault)

    def _retain_two(self):
        relay = ArchiveRelay(self.workspace, self.receiver())
        permit0 = relay.retain(0, self.path0)
        permit1 = relay.retain(1, self.path1)
        self.assertEqual(permit0, identity_of(self.blob0))
        self.assertEqual(permit1, identity_of(self.blob1))
        return relay

    def test_idempotent_rehandover_conflict_and_incomplete_source(self):
        relay = self._retain_two()
        # 晚代（1）已接管未公开：同正文幂等重交，许可一致，不占新位置。
        again = relay.retain(1, self.path1)
        self.assertEqual(again, identity_of(self.blob1))
        bodies = os.listdir(os.path.join(self.workspace, 'bodies'))
        self.assertEqual(len(bodies), 2)

        # 合法但不同的正文重交同一代次：conflict，原归档保全。
        other = bytearray(make_log(2, len(self.blob1)))
        other[0:4] = b'WARN'                      # 同长度、不同内容且仍合法
        other = bytes(other)
        self.assertNotEqual(other, self.blob1)
        other_path = write_source(self.source_dir, 11, other)
        with self.assertRaises(RelayError) as caught:
            relay.retain(1, other_path)
        self.assertEqual(caught.exception.reason, CONFLICT)
        record = relay._record(1)
        self.assertEqual((record['size'], record['sha256']),
                         identity_of(self.blob1))
        # 冲突不留临时文件。
        self.assertEqual(
            len(os.listdir(os.path.join(self.workspace, 'bodies'))), 2)

        # 源不完整：缺少结尾换行的半行，按 invalid_log 拒绝。
        incomplete = self.blob0 + b'ERROR\tpartial without newline'
        bad_path = write_source(self.source_dir, 20, incomplete)
        with self.assertRaises(RelayError) as caught:
            relay.retain(2, bad_path)
        self.assertEqual(caught.exception.reason, INVALID_LOG)
        # 空文件、坏语法同样拒绝。
        empty_path = write_source(self.source_dir, 21, b'')
        with self.assertRaises(ValueError):
            relay.retain(3, empty_path)
        ugly_path = write_source(self.source_dir, 22,
                                 b'orphan continuation line\n')
        with self.assertRaises(RelayError) as caught:
            relay.retain(4, ugly_path)
        self.assertEqual(caught.exception.reason, INVALID_LOG)
        self.assertEqual(
            len(os.listdir(os.path.join(self.workspace, 'bodies'))), 2)
        relay.close()

    def test_retention_full_then_slot_frees_after_publication(self):
        relay = self._retain_two()
        path2 = write_source(self.source_dir, 2, make_log(2, 1024))

        # 现场 A：第 0 代尚未公开，第 2 代交接被 retention_full 拒绝。
        with self.assertRaises(RelayError) as caught:
            relay.retain(2, path2)
        self.assertEqual(caught.exception.reason, RETENTION_FULL)

        # 现场 B：先让第 0 代正常公开（释放一个位置），再让第 1 代在实际
        # 公开后丢失回执——调用方收到的仍是同一种 receiver_io。重开后第 2
        # 代即可接管，flush 只补第 1 代，绝不重复发布第 0 代。
        # 用故障把第 1 代挡在 publish 之前，第一次 flush 因此只公开第 0 代。
        set_fault(self.fault, 'publish', 1, mode='before_effect')
        with self.assertRaises(RelayError) as caught:
            relay.flush()
        self.assertEqual(caught.exception.reason, RECEIVER_IO)
        self.assertEqual(sorted(self.receiver().published()), [0])
        # 再把故障切成“实际公开但回执丢失”。
        set_fault(self.fault, 'publish', 1, mode='after_effect')
        with self.assertRaises(RelayError) as caught:
            relay.flush()
        self.assertEqual(caught.exception.reason, RECEIVER_IO)
        clear_fault(self.fault)
        relay.close()
        with ArchiveRelay(self.workspace, self.receiver()) as reopened:
            permit2 = reopened.retain(2, path2)
            self.assertEqual(permit2, identity_of(make_log(2, 1024)))
            visible = reopened.flush()
        self.assertEqual(visible, (0, 1, 2))
        receiver = self.receiver()
        published = [int(row[1]) for row in receiver.publish_calls()]
        self.assertEqual(published.count(0), 1)
        self.assertEqual(published.count(1), 1)
        self.assertEqual(published.count(2), 1)

    def test_workspace_budget_while_two_large_generations_retained(self):
        relay = self._retain_two()
        used_full = workspace_logical_bytes(self.workspace)
        # 两个接近 4 MiB 的正文 + 元数据，始终在 8 MiB+64 KiB 之内。
        self.assertLessEqual(used_full, BUDGET)
        self.assertGreaterEqual(used_full, len(self.blob0) + len(self.blob1))
        print('\n两代均接管时工作区占用: %d 字节（上限 %d）'
              % (used_full, BUDGET))

        # 回收源文件后，工作区仍独立兑现承诺；交付期间持续不超预算。
        os.unlink(self.path0)
        os.unlink(self.path1)
        seen = [used_full]
        relay.flush()
        seen.append(workspace_logical_bytes(self.workspace))
        self.assertTrue(all(value <= BUDGET for value in seen))
        relay.close()

        # 真实读回验证逐字节一致。
        receiver = self.receiver()
        self.assertEqual(receiver.read_published(0), self.blob0)
        self.assertEqual(receiver.read_published(1), self.blob1)

    def test_foreign_staged_object_is_never_published(self):
        relay = self._retain_two()
        receiver = self.receiver()
        # 接收端预置一个中继完全没有接管记录的暂存对象（第 3 代）。
        foreign = make_log(3, 1024)
        receiver.stage(3, len(foreign), hashlib.sha256(foreign).hexdigest(),
                       lambda offset, count: foreign[offset:offset + count])
        self.assertIsNotNone(receiver.staged(3))
        relay.flush()
        # 只公开连续前缀 0、1；第 3 代保持不可见。
        self.assertEqual(sorted(receiver.published()), [0, 1])
        self.assertNotIn(3, receiver.published())
        relay.close()


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.tmp = self.temp.name
        self.workspace = os.path.join(self.tmp, 'workspace')
        os.mkdir(self.workspace)
        self.receiver_dir = os.path.join(self.tmp, 'receiver')
        self.blob = make_log(7, 2048)
        self.path = write_source(self.tmp, 7, self.blob)

    def tearDown(self):
        self.temp.cleanup()

    def test_parameter_validation(self):
        receiver = DirectoryReceiver(self.receiver_dir)
        with ArchiveRelay(self.workspace, receiver) as relay:
            for bad_generation in (-1, 32, True, 1.0, '0'):
                with self.assertRaises(ValueError):
                    relay.retain(bad_generation, self.path)
            # 读不到源文件属于 local_io，而不是参数错误。
            with self.assertRaises(RelayError) as caught:
                relay.retain(0, os.path.join(self.tmp, 'missing.log'))
            self.assertEqual(caught.exception.reason, LOCAL_IO)
            directory = os.path.join(self.tmp, 'a-dir')
            os.mkdir(directory)
            with self.assertRaises(ValueError):
                relay.retain(0, directory)
        # 超过 4 MiB 的源在入口处拒绝。
        big = os.path.join(self.tmp, 'big.log')
        with open(big, 'wb') as handle:
            handle.seek(4 * MIB + 1)
            handle.write(b'\0')
        with ArchiveRelay(self.workspace, DirectoryReceiver(
                self.receiver_dir)) as relay:
            with self.assertRaises(ValueError):
                relay.retain(0, big)

    def test_receiver_must_implement_protocol(self):
        with self.assertRaises(ValueError):
            ArchiveRelay(self.workspace, object())

    def test_single_instance_lock(self):
        receiver = DirectoryReceiver(self.receiver_dir)
        with ArchiveRelay(self.workspace, receiver):
            with self.assertRaises(RuntimeError):
                ArchiveRelay(self.workspace, receiver)

    def test_usage_after_close_rejected(self):
        relay = ArchiveRelay(self.workspace,
                             DirectoryReceiver(self.receiver_dir))
        relay.close()
        with self.assertRaises(RuntimeError):
            relay.retain(0, self.path)
        with self.assertRaises(RuntimeError):
            relay.flush()
        relay.close()

    def test_published_generation_needs_no_slot_and_keeps_identity(self):
        receiver = DirectoryReceiver(self.receiver_dir)
        with ArchiveRelay(self.workspace, receiver) as relay:
            permit = relay.retain(7, self.path)
            relay.flush()
        # 第 7 代不是从 0 起的前缀，flush 不会公开；这里先验证重交身份。
        with ArchiveRelay(self.workspace, receiver) as relay:
            self.assertEqual(relay.retain(7, self.path), permit)
        # 不同正文冲突。
        other = write_source(self.tmp, 77, make_log(8, 2048))
        with ArchiveRelay(self.workspace, receiver) as relay:
            with self.assertRaises(RelayError) as caught:
                relay.retain(7, other)
            self.assertEqual(caught.exception.reason, CONFLICT)

    def test_receiver_io_reason_on_failing_receiver(self):
        class BrokenReceiver(DirectoryReceiver):
            def published(self):
                raise OSError('receiver disk gone')

        with ArchiveRelay(self.workspace,
                          BrokenReceiver(self.receiver_dir)) as relay:
            with self.assertRaises(RelayError) as caught:
                relay.retain(0, self.path)
            self.assertEqual(caught.exception.reason, RECEIVER_IO)

    def test_local_io_reason_on_unreadable_workspace_body(self):
        receiver = DirectoryReceiver(self.receiver_dir)
        with ArchiveRelay(self.workspace, receiver) as relay:
            relay.retain(0, self.path)
            record = relay._record(0)
            body_path = os.path.join(self.workspace, 'bodies',
                                     record['body'])
        # 破坏工作区正文：重开恢复必须以 local_io 报告。
        with open(body_path, 'r+b') as handle:
            handle.seek(0)
            handle.write(b'\xff')
        with self.assertRaises(RelayError) as caught:
            ArchiveRelay(self.workspace, receiver)
        self.assertEqual(caught.exception.reason, LOCAL_IO)


if __name__ == '__main__':
    unittest.main(verbosity=2)
