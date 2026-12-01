"""Acceptance tests for ArchiveReplica / ReplicaError."""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from replica_support import RecordingBackup, workspace_logical_bytes
from tail import (
    BLOCK_UNAVAILABLE,
    LOCAL_IO,
    ArchiveReplica,
    ReplicaError,
    scan_coverage,
)

PROJECT = Path(__file__).resolve().parent
WORKER = PROJECT / 'replica_worker.py'


def digests_for(blob, block_size):
    count = (len(blob) + block_size - 1) // block_size
    return tuple(
        hashlib.sha256(blob[i * block_size:(i + 1) * block_size]).hexdigest()
        for i in range(count)
    )


def damage(path, offset, byte=0x00):
    with open(path, 'r+b') as handle:
        handle.seek(offset)
        current = handle.read(1)
        handle.seek(offset)
        handle.write(bytes((byte if current[0] != byte else byte ^ 0xFF,)))


def read_all(replica, size, chunk=65536):
    return b''.join(replica.read_at(offset, min(chunk, size - offset))
                    for offset in range(0, size, chunk))


class ScenarioOneTests(unittest.TestCase):
    """Small archive with a short tail block and a flaky backup."""

    def setUp(self):
        self.block_size = 4096
        # Whole, parseable log lines so scan_coverage stays lossless.
        line = b'INFO\tsealed line\n'
        self.assertEqual(len(line), 17)
        lines = 500                       # 8500 bytes -> blocks 0,1 full, 2 short
        self.blob = line * lines
        self.size = len(self.blob)
        self.assertEqual(self.size, 8500)
        self.digests = digests_for(self.blob, self.block_size)
        self.damage_one = self.block_size + 200     # inside block 1
        self.damage_two = 2 * self.block_size + 10  # inside short block 2

    def _open(self, tmp, backup=None, damaged=()):
        local = os.path.join(tmp, 'archive.log')
        with open(local, 'wb') as handle:
            handle.write(self.blob)
        for offset in damaged:
            damage(local, offset)
        workspace = os.path.join(tmp, 'workspace')
        os.mkdir(workspace)
        return local, workspace, ArchiveReplica(
            local, workspace=workspace, size=self.size,
            block_size=self.block_size, digests=self.digests,
            read_backup=backup)

    def test_fallback_read_local_damage_and_repair_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = RecordingBackup(self.blob, self.block_size)
            local, workspace, replica = self._open(
                tmp, backup, damaged=(self.damage_one, self.damage_two))

            with replica:
                # Slice crosses healthy block 0 and the first 4 bytes of the
                # damaged block 1; the damage itself is beyond the slice.
                good_slice = replica.read_at(0, self.block_size + 4)
                self.assertEqual(good_slice,
                                 self.blob[:self.block_size + 4])
                # Exactly one whole-block backup request, for block 1 only.
                self.assertEqual(backup.requests,
                                 [(self.block_size, self.block_size)])

                # Fallback reads never change the committed local coverage.
                # Blocks 1 and 2 are adjacent, so their ranges merge.
                self.assertEqual(
                    replica.local_damage(),
                    ((self.block_size, self.size),))

                # A same-length but wrong-version backup block is rejected;
                # the healthy prefix must not be returned.
                backup.corrupt_blocks = {1}
                with self.assertRaises(ReplicaError) as caught:
                    replica.read_at(0, self.block_size + 4)
                self.assertEqual(caught.exception.reason,
                                 BLOCK_UNAVAILABLE)
                self.assertEqual(caught.exception.block, 1)
                self.assertIsInstance(caught.exception, OSError)

                # Block 1 can be served again correctly, but the short tail
                # block cannot. Small reads on block 1 still succeed.
                backup.corrupt_blocks = set()
                backup.fail_blocks = {2}
                small = replica.read_at(self.block_size, 8)
                self.assertEqual(small,
                                 self.blob[self.block_size:
                                           self.block_size + 8])
                with self.assertRaises(ReplicaError) as caught:
                    replica.read_at(2 * self.block_size, 4)
                self.assertEqual(caught.exception.reason,
                                 BLOCK_UNAVAILABLE)
                self.assertEqual(caught.exception.block, 2)

                # The combined repair must fail atomically on the tail block.
                before_calls = []
                with self.assertRaises(ReplicaError) as caught:
                    replica.repair((1, 2),
                                   before_commit=lambda: before_calls.append(1))
                self.assertEqual(caught.exception.reason,
                                 BLOCK_UNAVAILABLE)
                self.assertEqual(caught.exception.block, 2)
                self.assertEqual(before_calls, [])

            # Reopen with the backup disconnected: both bad blocks stay
            # unreadable and no half-committed repair is visible.
            replica = ArchiveReplica(
                local, workspace=workspace, size=self.size,
                block_size=self.block_size, digests=self.digests)
            with replica:
                self.assertEqual(replica.local_damage(),
                                 ((self.block_size, self.size),))
                with self.assertRaises(ReplicaError) as caught:
                    replica.read_at(self.block_size, 8)
                self.assertEqual(caught.exception.reason,
                                 BLOCK_UNAVAILABLE)
                # The verdict still names the block that could not be read.
                self.assertEqual(caught.exception.block, 1)
            replica.close()

            # Repair the backup, then retry the original request successfully.
            backup.fail_blocks = set()
            replica = ArchiveReplica(
                local, workspace=workspace, size=self.size,
                block_size=self.block_size, digests=self.digests,
                read_backup=backup)
            with replica:
                requests_before = len(backup.requests)
                repaired = replica.repair((1, 2))
                self.assertEqual(repaired, (1, 2))
                self.assertEqual(
                    backup.requested_blocks[requests_before:], (1, 2))
                self.assertEqual(
                    replica.read_at(0, self.block_size + 4),
                    self.blob[:self.block_size + 4])

            # Reopen disconnected: the whole archive now reads locally.
            replica = ArchiveReplica(
                local, workspace=workspace, size=self.size,
                block_size=self.block_size, digests=self.digests)
            with replica:
                self.assertEqual(read_all(replica, self.size), self.blob)
                self.assertEqual(replica.local_damage(), ())
                unknown = scan_coverage(replica.read_at, size=self.size,
                                        damaged=replica.local_damage())
                self.assertEqual(unknown, ())

                # Repeating the repair on healthy blocks never touches the
                # backup and does not run the commit hook.
                requests_before = len(backup.requests)
                hook_calls = []
                self.assertEqual(
                    replica.repair((1, 2),
                                   before_commit=lambda: hook_calls.append(1)),
                    ())
                self.assertEqual(len(backup.requests), requests_before)
                self.assertEqual(hook_calls, [])

    def test_adjacent_damaged_blocks_merge_into_one_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            local, workspace, replica = self._open(
                tmp, RecordingBackup(self.blob, self.block_size),
                damaged=(self.damage_one,
                         self.block_size + 4000))
            with replica:
                self.assertEqual(
                    replica.local_damage(),
                    ((self.block_size, 2 * self.block_size),))

    def test_backup_failure_modes_are_all_block_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            local, workspace, replica = self._open(
                tmp, None, damaged=(self.damage_one,))
            with replica:
                # No callback configured.
                with self.assertRaises(ReplicaError) as caught:
                    replica.read_at(self.block_size, 4)
                self.assertEqual(caught.exception.reason,
                                 BLOCK_UNAVAILABLE)
                self.assertEqual(caught.exception.block, 1)
            replica.close()

            bad_responses = [
                lambda o, n: (_ for _ in ()).throw(OSError('boom')),
                lambda o, n: 'not bytes',
                lambda o, n: b'x' * (n - 1),
                lambda o, n: b'x' * (n + 1),
                lambda o, n: b'x' * n,
            ]
            for response in bad_responses:
                replica = ArchiveReplica(
                    local, workspace=workspace, size=self.size,
                    block_size=self.block_size, digests=self.digests,
                    read_backup=response)
                with replica:
                    with self.assertRaises(ReplicaError) as caught:
                        replica.read_at(self.block_size, 4)
                    self.assertEqual(caught.exception.reason,
                                     BLOCK_UNAVAILABLE)
                    self.assertEqual(caught.exception.block, 1)
                replica.close()


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.block_size = 4096
        self.blob = bytes((i % 251 for i in range(4096 * 2 + 123)))
        self.size = len(self.blob)
        self.digests = digests_for(self.blob, self.block_size)

    def _fresh(self, tmp, backup=None, blob=None):
        blob = self.blob if blob is None else blob
        local = os.path.join(tmp, 'archive.log')
        with open(local, 'wb') as handle:
            handle.write(blob)
        workspace = os.path.join(tmp, 'workspace')
        os.mkdir(workspace)
        return local, workspace

    def test_constructor_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            local, workspace = self._fresh(tmp)
            kwargs = dict(workspace=workspace, size=self.size,
                          block_size=self.block_size, digests=self.digests)
            with self.assertRaises(ValueError):
                ArchiveReplica(local, **{**kwargs, 'size': 0})
            with self.assertRaises(ValueError):
                ArchiveReplica(local, **{**kwargs,
                                         'size': 64 * 1024 * 1024 + 1})
            with self.assertRaises(ValueError):
                ArchiveReplica(local, **{**kwargs, 'block_size': 2048})
            with self.assertRaises(ValueError):
                ArchiveReplica(local, **{**kwargs,
                                         'digests': self.digests[:-1]})
            bad_digests = list(self.digests)
            bad_digests[0] = 'A' + bad_digests[0][1:]
            with self.assertRaises(ValueError):
                ArchiveReplica(local, **{**kwargs,
                                         'digests': tuple(bad_digests)})
            # Local file length mismatch.
            with open(local, 'r+b') as handle:
                handle.truncate(self.size - 1)
            with self.assertRaises(ValueError):
                ArchiveReplica(local, **kwargs)

    def test_reopen_requires_identical_archive_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            local, workspace = self._fresh(tmp)
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests):
                pass
            with self.assertRaises(ValueError):
                ArchiveReplica(local, workspace=workspace,
                               size=self.size - 1,
                               block_size=self.block_size,
                               digests=self.digests[:-1])

    def test_read_and_repair_parameter_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            local, workspace = self._fresh(tmp)
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests) as replica:
                for args in ((-1, 1), (0, 0), (0, 65537),
                             (self.size, 1), (True, 1)):
                    with self.assertRaises(ValueError):
                        replica.read_at(*args)
                for bad in ([], [0] * 65, [-1], [self._block_count()],
                            [0, 0]):
                    with self.assertRaises(ValueError):
                        replica.repair(bad)

    def _block_count(self):
        return (self.size + self.block_size - 1) // self.block_size

    def test_healthy_repair_skips_backup_and_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = RecordingBackup(self.blob, self.block_size)
            local, workspace = self._fresh(tmp, backup)
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests,
                                read_backup=backup) as replica:
                hook = []
                self.assertEqual(
                    replica.repair((0, 1),
                                   before_commit=lambda: hook.append(1)),
                    ())
                self.assertEqual(backup.requests, [])
                self.assertEqual(hook, [])

    def test_before_commit_exception_rolls_back_but_instance_stays_usable(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = RecordingBackup(self.blob, self.block_size)
            local, workspace = self._fresh(tmp, backup)
            damage(local, self.block_size + 5)
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests,
                                read_backup=backup) as replica:
                def boom():
                    raise ValueError('commit rejected')

                with self.assertRaises(ValueError):
                    replica.repair((1,), before_commit=boom)

                # Pre-batch coverage restored: block 1 still damaged locally.
                self.assertEqual(
                    replica.local_damage(),
                    ((self.block_size, 2 * self.block_size),))
                self.assertEqual(os.listdir(
                    os.path.join(workspace, 'staging')), [])
                self.assertFalse(os.path.exists(
                    os.path.join(workspace, 'pending.json')))

                # The same instance can still read via backup and then repair.
                self.assertEqual(
                    replica.read_at(self.block_size, 4),
                    self.blob[self.block_size:self.block_size + 4])
                self.assertEqual(replica.repair((1,)), (1,))
                self.assertEqual(replica.local_damage(), ())

    def test_reentrant_callback_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = RecordingBackup(self.blob, self.block_size)
            local, workspace = self._fresh(tmp, backup)
            damage(local, self.block_size + 5)
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests,
                                read_backup=backup) as replica:
                def reenter():
                    replica.local_damage()

                with self.assertRaises(RuntimeError):
                    replica.repair((1,), before_commit=reenter)
                self.assertEqual(replica.repair((1,)), (1,))

    def test_failed_batch_leaves_earlier_commits_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = RecordingBackup(self.blob, self.block_size,
                                     fail_blocks={2})
            local, workspace = self._fresh(tmp, backup)
            damage(local, self.block_size + 5)
            damage(local, 2 * self.block_size + 5)
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests,
                                read_backup=backup) as replica:
                self.assertEqual(replica.repair((1,)), (1,))
                with self.assertRaises(ReplicaError) as caught:
                    replica.repair((2,))
                self.assertEqual(caught.exception.reason,
                                 BLOCK_UNAVAILABLE)
                self.assertEqual(caught.exception.block, 2)
                # Earlier batch still committed and locally readable.
                self.assertEqual(
                    replica.local_damage(),
                    ((2 * self.block_size, self.size),))

    def test_single_instance_lock_blocks_a_second_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            local, workspace = self._fresh(tmp)
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests) as replica:
                with self.assertRaises(RuntimeError):
                    ArchiveReplica(local, workspace=workspace,
                                   size=self.size,
                                   block_size=self.block_size,
                                   digests=self.digests)
            # The lock is released on close; reopening works and finds the
            # same workspace.
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests) as reopened:
                self.assertEqual(reopened.local_damage(), ())

    def test_cannot_use_replica_after_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            local, workspace = self._fresh(tmp)
            replica = ArchiveReplica(local, workspace=workspace,
                                     size=self.size,
                                     block_size=self.block_size,
                                     digests=self.digests)
            replica.close()
            with self.assertRaises(RuntimeError):
                replica.read_at(0, 1)
            with self.assertRaises(RuntimeError):
                replica.local_damage()
            with self.assertRaises(RuntimeError):
                replica.repair((0,))
            # close() is idempotent.
            replica.close()

    def test_repair_requests_each_damaged_block_once_in_ascending_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = RecordingBackup(self.blob, self.block_size)
            local, workspace = self._fresh(tmp, backup)
            damage(local, self.block_size + 5)
            damage(local, 2 * self.block_size + 5)
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests,
                                read_backup=backup) as replica:
                # Fallback reads happen first; they may not vouch for repair.
                replica.read_at(self.block_size, 4)
                replica.read_at(2 * self.block_size, 4)
                replica.read_at(self.block_size, 4)
                fallback_requests = len(backup.requests)
                # Descending input still produces ascending backup order.
                self.assertEqual(replica.repair((2, 1)), (1, 2))
                repair_requests = backup.requested_blocks[fallback_requests:]
                self.assertEqual(repair_requests, (1, 2))
                # Exactly one repair request per damaged block.
                self.assertEqual(len(repair_requests), 2)

    def test_max_batch_respects_workspace_byte_budget(self):
        # 64 KiB blocks, well over 64 blocks: a full 64-block batch must keep
        # all archive bytes inside the workspace within the contract ceiling.
        block_size = 64 * 1024
        size = 80 * block_size
        blob = bytes((i % 251 for i in range(size)))
        digests = digests_for(blob, block_size)
        with tempfile.TemporaryDirectory() as tmp:
            local = os.path.join(tmp, 'archive.log')
            with open(local, 'wb') as handle:
                handle.write(blob)
            targets = list(range(1, 65))
            for block in targets:
                damage(local, block * block_size + 3)
            workspace = os.path.join(tmp, 'workspace')
            os.mkdir(workspace)
            backup = RecordingBackup(blob, block_size)
            with ArchiveReplica(local, workspace=workspace, size=size,
                                block_size=block_size, digests=digests,
                                read_backup=backup) as replica:
                self.assertEqual(replica.repair(targets), tuple(targets))
            # At peak the batch held 64 blocks of staging; once committed the
            # same logical volume lives under repairs/, plus <= 64 KiB of
            # metadata headroom.
            used = workspace_logical_bytes(workspace)
            self.assertLessEqual(used, 64 * block_size + 64 * 1024)
            self.assertGreaterEqual(used, 64 * block_size)

    def test_local_io_error_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = RecordingBackup(self.blob, self.block_size)
            local, workspace = self._fresh(tmp, backup)
            damage(local, self.block_size + 5)
            replica = ArchiveReplica(local, workspace=workspace,
                                     size=self.size,
                                     block_size=self.block_size,
                                     digests=self.digests,
                                     read_backup=backup)
            with replica:
                replica.repair((1,))
                repair_file = os.path.join(workspace, 'repairs', '1')
                with open(repair_file, 'r+b') as handle:
                    handle.seek(0)
                    handle.write(b'\xff')
                with self.assertRaises(ReplicaError) as caught:
                    replica.local_damage()
                self.assertEqual(caught.exception.reason, LOCAL_IO)


class ScenarioTwoTests(unittest.TestCase):
    """~24 MiB archive, hard exits and workspace byte budget."""

    def setUp(self):
        self.block_size = 64 * 1024
        self.size = 24 * 1024 * 1024 + 123
        self.blob = bytes((i % 251 for i in range(self.size)))
        self.digests = digests_for(self.blob, self.block_size)
        self.first_block = 2
        self.bad_blocks = (10, 20)

    def _write_manifest(self, directory):
        manifest = os.path.join(directory, 'manifest.json')
        with open(manifest, 'w', encoding='utf-8') as handle:
            json.dump({
                'blob': base64.b64encode(self.blob).decode('ascii'),
                'block_size': self.block_size,
                'digests': list(self.digests),
            }, handle)
        return manifest

    def _run_worker(self, mode, manifest, local, workspace, blocks):
        result = subprocess.run(
            [sys.executable, '-I', str(WORKER), mode, manifest, local,
             workspace, *(str(b) for b in blocks)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0,
                         result.stderr.decode('utf-8', 'replace'))
        return result.stdout.decode('utf-8', 'replace').strip()

    def test_hard_exit_before_commit_and_after_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = os.path.join(tmp, 'archive.log')
            with open(local, 'wb') as handle:
                handle.write(self.blob)
            for block in (self.first_block,) + self.bad_blocks:
                damage(local, block * self.block_size + 7)
            workspace = os.path.join(tmp, 'workspace')
            os.mkdir(workspace)
            manifest = self._write_manifest(tmp)
            backup = RecordingBackup(self.blob, self.block_size)

            # A small, normally committed repair first.
            with ArchiveReplica(local, workspace=workspace, size=self.size,
                                block_size=self.block_size,
                                digests=self.digests,
                                read_backup=backup) as replica:
                self.assertEqual(
                    replica.repair((self.first_block,)),
                    (self.first_block,))
            steady = workspace_logical_bytes(workspace)

            # Child process reaches before_commit and exits without cleanup.
            # It produces no output: os._exit runs inside the hook itself.
            output = self._run_worker('crash-before-commit', manifest,
                                      local, workspace,
                                      list(self.bad_blocks))
            self.assertEqual(output, '')
            prepared = workspace_logical_bytes(workspace)
            # Budget: one earlier repair + this batch's two bad blocks + 64 KiB.
            ceiling = 3 * self.block_size + 64 * 1024
            self.assertLessEqual(prepared, ceiling)
            self.assertGreaterEqual(
                prepared, 2 * self.block_size + self.block_size)
            self.assertTrue(os.path.exists(
                os.path.join(workspace, 'pending.json')))
            self.assertTrue(os.path.exists(
                os.path.join(workspace, 'staging',
                             str(self.bad_blocks[0]))))

            # Parent reopens without a backup: recovery rolls the batch back.
            replica = ArchiveReplica(local, workspace=workspace,
                                     size=self.size,
                                     block_size=self.block_size,
                                     digests=self.digests)
            with replica:
                damage_ranges = replica.local_damage()
                self.assertEqual(
                    [start // self.block_size for start, _end in
                     damage_ranges],
                    list(self.bad_blocks))
                for block in self.bad_blocks:
                    with self.assertRaises(ReplicaError) as caught:
                        replica.read_at(block * self.block_size, 4)
                    self.assertEqual(caught.exception.reason,
                                     BLOCK_UNAVAILABLE)
                # Earlier committed repair survived without a backup.
                offset = self.first_block * self.block_size
                self.assertEqual(
                    replica.read_at(offset, 4),
                    self.blob[offset:offset + 4])
            replica.close()
            self.assertEqual(
                os.listdir(os.path.join(workspace, 'staging')), [])
            self.assertFalse(os.path.exists(
                os.path.join(workspace, 'pending.json')))
            rolled_back = workspace_logical_bytes(workspace)
            self.assertLessEqual(rolled_back,
                                 self.block_size + 64 * 1024)
            self.assertLessEqual(rolled_back, prepared)
            self.assertGreaterEqual(rolled_back, steady - 64 * 1024)

            # Retry the batch successfully, then exit hard right after return.
            output = self._run_worker('exit-after-commit', manifest,
                                      local, workspace,
                                      list(self.bad_blocks))
            self.assertIn('worker repaired blocks=(10, 20)', output)

            # Parent reopens disconnected: both blocks read locally.
            replica = ArchiveReplica(local, workspace=workspace,
                                     size=self.size,
                                     block_size=self.block_size,
                                     digests=self.digests)
            with replica:
                self.assertEqual(replica.local_damage(), ())
                for block in (self.first_block,) + self.bad_blocks:
                    offset = block * self.block_size
                    self.assertEqual(
                        replica.read_at(offset, 16),
                        self.blob[offset:offset + 16])
                # Whole-archive byte equality, read through the public API.
                self.assertEqual(read_all(replica, self.size), self.blob)
            replica.close()
            self.assertLessEqual(
                workspace_logical_bytes(workspace),
                3 * self.block_size + 64 * 1024)

    def test_hard_exit_mid_rename_is_finished_without_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = os.path.join(tmp, 'archive.log')
            with open(local, 'wb') as handle:
                handle.write(self.blob)
            for block in self.bad_blocks:
                damage(local, block * self.block_size + 7)
            workspace = os.path.join(tmp, 'workspace')
            os.mkdir(workspace)
            manifest = self._write_manifest(tmp)

            output = self._run_worker('crash-mid-rename', manifest,
                                      local, workspace,
                                      list(self.bad_blocks))
            self.assertIn('renamed block %d' % self.bad_blocks[0], output)
            # One rename happened, the other block is still only staged, and
            # both durable markers survive.
            self.assertTrue(os.path.exists(
                os.path.join(workspace, 'repairs',
                             str(self.bad_blocks[0]))))
            self.assertTrue(os.path.exists(
                os.path.join(workspace, 'staging',
                             str(self.bad_blocks[1]))))
            self.assertTrue(os.path.exists(
                os.path.join(workspace, 'commit.json')))

            # No backup callback at all: recovery must finish the commit.
            replica = ArchiveReplica(local, workspace=workspace,
                                     size=self.size,
                                     block_size=self.block_size,
                                     digests=self.digests)
            with replica:
                self.assertEqual(replica.local_damage(), ())
                self.assertEqual(read_all(replica, self.size), self.blob)
                self.assertFalse(os.path.exists(
                    os.path.join(workspace, 'commit.json')))
                self.assertFalse(os.path.exists(
                    os.path.join(workspace, 'pending.json')))
                self.assertEqual(os.listdir(
                    os.path.join(workspace, 'staging')), [])
            replica.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
