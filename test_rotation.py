import os
import resource
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tail import (
    DUP_SOURCE,
    RETENTION_FULL,
    SEALED,
    UNKNOWN_GENERATION,
    UNREAD_BYTES,
    Event,
    LogDiscontinuity,
    RotationCollector,
    RotationError,
)


def append_bytes(path, data):
    with open(path, 'ab') as writer:
        writer.write(data)
        writer.flush()


def append_fd(path):
    # Reopening an unlinked inode must position writes at its current end.
    return os.open(path, os.O_RDWR | os.O_APPEND)


def fd_count():
    return len(os.listdir('/proc/self/fd'))


def peak_rss_kib():
    try:
        with open('/proc/self/status') as status:
            for line in status:
                if line.startswith('VmHWM:'):
                    return int(line.split()[1])
    except OSError:
        pass
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


class ScenarioOneTests(unittest.TestCase):
    def test_rotation_alert_first_audit_order_and_retention(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'workspace'
            workspace.mkdir()
            source_dir = tmp / 'logs'
            source_dir.mkdir()
            active = source_dir / 'service.log'
            active.write_bytes(b'INFO\tboot\nERROR\ttimeout\n')

            with RotationCollector(workspace) as collector:
                self.assertEqual(collector.attach(active), 0)
                self.assertEqual(collector.scan(0, limit=64), 1)
                self.assertEqual(collector.retained_generations, (0,))

                # Rename and unlink the old path; the collector keeps the inode.
                renamed = source_dir / 'service.log.1'
                active.rename(renamed)
                old_writer = append_fd(renamed)
                renamed.unlink()
                # A new file appears at the same path and gets generation 1.
                active.write_bytes(b'ERROR\tboom\nINFO\tnext\n')
                self.assertEqual(collector.attach(active), 1)

                # The old writer appends an unfinished stack frame.
                os.write(old_writer, b'  at frame.part')
                with self.assertRaises(RotationError) as caught:
                    collector.seal(0)
                self.assertEqual(caught.exception.reason, UNREAD_BYTES)

                # Generation 1 completes an ERROR; alerts may jump ahead.
                self.assertEqual(collector.scan(1), 1)
                alert_batch = collector.read('alert')
                self.assertIsNotNone(alert_batch)
                alert_token, alert_records = alert_batch
                self.assertEqual(alert_records, ((0, Event(1, 'ERROR', ('boom',))),))

                # Re-reading with another limit replays the same batch.
                replay_token, replay_records = collector.read('alert', limit=4)
                self.assertEqual(replay_token, alert_token)
                self.assertEqual(replay_records, alert_records)

                # Audit may read completed events of the unsealed front
                # generation but must never cross into generation 1.
                audit_token, audit_records = collector.read('audit', limit=8)
                self.assertEqual(audit_records, ((0, Event(0, 'INFO', ('boot',))),))
                # The pending batch is replayed with its original token and
                # content, even when a different limit is supplied.
                again_token, again_records = collector.read('audit', limit=2)
                self.assertEqual(again_token, audit_token)
                self.assertEqual(again_records, audit_records)

                # Finish the stack frame and seal generation 0.
                os.write(old_writer, b'ial\n')
                os.close(old_writer)
                self.assertEqual(collector.scan(0), 0)
                self.assertEqual(collector.seal(0), 1)
                with self.assertRaises(RotationError) as caught:
                    collector.seal(0)
                self.assertEqual(caught.exception.reason, SEALED)
                with self.assertRaises(RotationError) as caught:
                    collector.scan(0)
                self.assertEqual(caught.exception.reason, SEALED)

                # Global alert commit order: generation 1 boom first, then the
                # sealed generation 0 timeout, with its full stack frame.
                self.assertTrue(collector.ack('alert', alert_token))
                timeout_token, timeout_records = collector.read('alert')
                timeout_start = len(b'INFO\tboot\n')
                self.assertEqual(
                    timeout_records,
                    ((timeout_start,
                      Event(0, 'ERROR', ('timeout', '  at frame.partial'))),))

                # Audit drains generation 0 in order.
                self.assertTrue(collector.ack('audit', audit_token))
                audit2_token, audit2 = collector.read('audit')
                self.assertEqual(
                    audit2,
                    ((timeout_start,
                      Event(0, 'ERROR', ('timeout', '  at frame.partial'))),))
                self.assertTrue(collector.ack('audit', audit2_token))

                # Alert still owes the timeout: both slots stay occupied.
                self.assertEqual(collector.retained_generations, (0, 1))
                active.write_bytes(b'INFO\tthird\n')
                with self.assertRaises(RotationError) as caught:
                    collector.attach(active)
                self.assertEqual(caught.exception.reason, RETENTION_FULL)

                # An audit token cannot be used on the alert lane.
                self.assertFalse(collector.ack('alert', audit2_token))
                with self.assertRaises(RotationError) as caught:
                    collector.attach(active)
                self.assertEqual(caught.exception.reason, RETENTION_FULL)

                # The correct alert token releases generation 0's slot.
                self.assertTrue(collector.ack('alert', timeout_token))
                self.assertEqual(collector.retained_generations, (1,))
                self.assertFalse(collector.ack('alert', timeout_token))

                # A hard link to the retained generation 1 inode is rejected.
                hard_link = source_dir / 'hard.log'
                os.link(active, hard_link)
                with self.assertRaises(RotationError) as caught:
                    collector.attach(hard_link)
                self.assertEqual(caught.exception.reason, DUP_SOURCE)
                self.assertEqual(collector.retained_generations, (1,))

                # A brand new file gets the still-consecutive generation 2.
                gen2 = source_dir / 'service2.log'
                gen2.write_bytes(b'INFO\tfresh\n')
                self.assertEqual(collector.attach(gen2), 2)
                self.assertEqual(collector.retained_generations, (1, 2))

                fds_before_exit = fd_count()
                open_at_exit = len(collector.retained_generations)
            self.assertEqual(os.listdir(workspace), [])
            self.assertLessEqual(fd_count(), fds_before_exit - open_at_exit)


class ScenarioTwoTests(unittest.TestCase):
    def test_failed_scan_is_atomic_and_fix_keeps_offsets(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'workspace'
            workspace.mkdir()
            log = tmp / 'service.log'
            log.write_bytes(b'ERROR\tfirst\nINFO\tsecond\n')

            with RotationCollector(workspace) as collector:
                self.assertEqual(collector.attach(log), 0)
                self.assertEqual(collector.scan(0), 1)

                # Pending batches exist in both lanes before the failing scan.
                alert_token, alert_batch = collector.read('alert')
                self.assertEqual(alert_batch,
                                 ((0, Event(0, 'ERROR', ('first',))),))
                audit_token, audit_batch = collector.read('audit')
                self.assertEqual(audit_batch,
                                 ((0, Event(0, 'ERROR', ('first',))),))

                # One scan first completes an event, then hits a bad line.
                append_bytes(log, b'INFO\tthird\nbadline\nINFO\tfourth\n')
                with self.assertRaises(LogDiscontinuity):
                    collector.scan(0, limit=16)

                # Nothing from the failed scan is visible; old batches replay.
                same_alert, same_alert_records = collector.read('alert', limit=2)
                self.assertEqual(same_alert, alert_token)
                self.assertEqual(same_alert_records, alert_batch)
                same_audit, same_audit_records = collector.read('audit', limit=2)
                self.assertEqual(same_audit, audit_token)
                self.assertEqual(same_audit_records, audit_batch)
                self.assertTrue(collector.ack('alert', alert_token))
                self.assertTrue(collector.ack('audit', audit_token))
                self.assertIsNone(collector.read('audit'))
                self.assertIsNone(collector.read('alert'))

                # Repair only the bad tail of the not-yet-scanned region.
                good_prefix = b'ERROR\tfirst\nINFO\tsecond\nINFO\tthird\n'
                with open(log, 'r+b') as writer:
                    writer.truncate(len(good_prefix))
                    writer.seek(len(good_prefix))
                    writer.write(b'  detail\nINFO\tfourth\n')
                    writer.flush()

                # Resuming uses the original cursor; offsets are source bytes.
                # The repair lets two events close during this scan; the final
                # fourth event stays pending until the seal commits it.
                self.assertEqual(collector.scan(0, limit=16), 2)
                self.assertEqual(collector.seal(0), 1)
                expected = [
                    (0, Event(0, 'ERROR', ('first',))),
                    (len(b'ERROR\tfirst\n'), Event(0, 'INFO', ('second',))),
                    (len(b'ERROR\tfirst\nINFO\tsecond\n'),
                     Event(0, 'INFO', ('third', '  detail'))),
                    (len(b'ERROR\tfirst\nINFO\tsecond\nINFO\tthird\n  detail\n'),
                     Event(0, 'INFO', ('fourth',))),
                ]
                seen = []
                while True:
                    batch = collector.read('audit', limit=2)
                    if batch is None:
                        break
                    token, records = batch
                    seen.extend(records)
                    # Interleaved alert reads never disturb audit progress.
                    collector.read('alert', limit=3)
                    self.assertTrue(collector.ack('audit', token))
                # The already-acknowledged first event must not reappear; the
                # remaining three are delivered exactly once at source offsets.
                self.assertEqual(seen, expected[1:])

                # Every event is delivered exactly once: another read is empty.
                self.assertIsNone(collector.read('audit'))


class ScenarioThreeTests(unittest.TestCase):
    def test_large_backlog_resources_and_unlinked_source(self):
        events = 3072
        line_size = 4096
        lines_per_event = 4
        event_size = line_size * lines_per_event

        def header(seq):
            payload = ('ERROR\t%d ' % seq).encode()
            return payload + b'x' * (line_size - len(payload) - 1) + b'\n'

        def stack_line(seq, part):
            payload = (' %d.%d ' % (seq, part)).encode()
            return payload + b'y' * (line_size - len(payload) - 1) + b'\n'

        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'workspace'
            workspace.mkdir()
            big = tmp / 'backlog.log'
            with open(big, 'wb') as writer:
                for seq in range(events):
                    writer.write(header(seq))
                    for part in range(1, lines_per_event):
                        writer.write(stack_line(seq, part))
            total_bytes = events * event_size
            self.assertEqual(big.stat().st_size, total_bytes)

            baseline_rss = peak_rss_kib()
            baseline_fds = fd_count()
            spill_peak = 0

            with RotationCollector(workspace, max_generations=2) as collector:
                self.assertEqual(collector.attach(big), 0)
                # The source path is unlinked before any scanning happens.
                big.unlink()
                self.assertFalse(big.exists())

                # Generation 1 with one ERROR completed before the backlog runs.
                gen1 = tmp / 'fresh.log'
                gen1.write_bytes(b'ERROR\tnew-error\nINFO\tnew-info\n')
                self.assertEqual(collector.attach(gen1), 1)
                self.assertEqual(collector.scan(1), 1)
                token, records = collector.read('alert')
                self.assertEqual(records, ((0, Event(1, 'ERROR', ('new-error',))),))
                self.assertTrue(collector.ack('alert', token))

                # Scan the whole 48 MiB backlog in line batches.
                remaining_lines = events * lines_per_event
                scanned_events = 0
                while remaining_lines:
                    batch = min(1024, remaining_lines)
                    scanned_events += collector.scan(0, limit=batch)
                    remaining_lines -= batch
                self.assertEqual(scanned_events, events - 1)
                self.assertEqual(collector.seal(0), 1)

                gen0 = collector._generations[0]
                gen1_state = collector._generations[1]
                spill_peak = gen0.spill_size + gen1_state.spill_size
                source_bytes = total_bytes + gen1.stat().st_size
                allowance = source_bytes + 2 * 1024 * 1024
                self.assertLessEqual(spill_peak, allowance)

                # At operation-return points only source descriptors are held.
                self.assertLessEqual(fd_count() - baseline_fds,
                                     collector.max_generations + 3)
                pre_token, pre_records = collector.read('audit', limit=64)
                self.assertLessEqual(fd_count() - baseline_fds,
                                     collector.max_generations + 3)
                # The first audit batch is acknowledged before the main loop.
                for offset, event in pre_records:
                    seq = offset // event_size
                    self.assertEqual(offset, seq * event_size)
                    self.assertEqual(event.generation, 0)
                self.assertTrue(collector.ack('audit', pre_token))
                audited = len(pre_records)

                # Audit reads every remaining backlog event, offset and body.
                while audited < events:
                    batch = collector.read('audit', limit=64)
                    self.assertIsNotNone(batch)
                    token, records = batch
                    for start, event in records:
                        seq = audited
                        self.assertEqual(start, seq * event_size)
                        self.assertEqual(event.generation, 0)
                        self.assertEqual(event.level, 'ERROR')
                        self.assertEqual(len(event.lines), lines_per_event)
                        self.assertEqual(event.lines[0],
                                         header(seq)[len('ERROR\t'):-1].decode())
                        self.assertEqual(event.lines[1],
                                         stack_line(seq, 1)[:-1].decode())
                        audited += 1
                    self.assertTrue(collector.ack('audit', token))
                self.assertEqual(audited, events)

                # Alerts for generation 0 follow in commit order, also exact.
                alerted = 0
                while alerted < events:
                    batch = collector.read('alert', limit=64)
                    self.assertIsNotNone(batch)
                    token, records = batch
                    for start, event in records:
                        self.assertEqual(start, alerted * event_size)
                        self.assertEqual((event.generation, event.level), (0, 'ERROR'))
                        alerted += 1
                    self.assertTrue(collector.ack('alert', token))
                self.assertEqual(alerted, events)

                # Audit then continues into sealed generation 1.
                token, records = collector.read('audit', limit=16)
                self.assertEqual(records[0][0], 0)
                self.assertEqual(records[0][1].generation, 1)
                self.assertTrue(collector.ack('audit', token))

                rss_growth = peak_rss_kib() - baseline_rss
                fds_before_exit = fd_count()
                open_at_exit = len(collector.retained_generations)
            self.assertEqual(os.listdir(workspace), [])
            self.assertLessEqual(fd_count(), fds_before_exit - open_at_exit)

        rss_growth = peak_rss_kib() - baseline_rss
        print('\n[backlog] events=%d source=%d MiB rss_peak_delta=%d KiB (%.1f MiB) '
              'spill_peak=%d MiB fd_delta_at_returns<=%d'
              % (events, total_bytes // (1024 * 1024), rss_growth,
                 rss_growth / 1024, spill_peak // (1024 * 1024), 5))
        self.assertLessEqual(rss_growth, 12 * 1024)


class ContractTests(unittest.TestCase):
    def test_constructor_validation(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'ws'
            workspace.mkdir()
            with self.assertRaises(ValueError):
                RotationCollector(workspace, max_generations=1)
            with self.assertRaises(ValueError):
                RotationCollector(workspace, max_generations=9)
            with self.assertRaises(ValueError):
                RotationCollector(workspace, max_line=31)
            with self.assertRaises(ValueError):
                RotationCollector(workspace, max_line=5000, max_event_bytes=4000)
            with self.assertRaises(ValueError):
                RotationCollector(workspace, max_event_bytes=20000)
            (workspace / 'occupied').write_bytes(b'x')
            with self.assertRaises(ValueError):
                RotationCollector(workspace)

    def test_unknown_and_invalid_arguments(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'ws'
            workspace.mkdir()
            log = tmp / 'a.log'
            log.write_bytes(b'INFO\tx\n')
            with RotationCollector(workspace) as collector:
                for call in (lambda: collector.scan(9),
                             lambda: collector.seal(9),
                             lambda: collector.scan(0, limit=0),
                             lambda: collector.scan(0, limit=1025)):
                    with self.assertRaises((RotationError, ValueError)):
                        call()
                with self.assertRaises(RotationError) as caught:
                    collector.scan(9)
                self.assertEqual(caught.exception.reason, UNKNOWN_GENERATION)
                with self.assertRaises(RotationError) as caught:
                    collector.seal(9)
                self.assertEqual(caught.exception.reason, UNKNOWN_GENERATION)
                with self.assertRaises(ValueError):
                    collector.read('bogus')
                with self.assertRaises(ValueError):
                    collector.read('audit', limit=0)
                with self.assertRaises(ValueError):
                    collector.read('alert', limit=65)
                with self.assertRaises(ValueError):
                    collector.ack('audit', 123)
                self.assertFalse(collector.ack('audit', 'no-such-token'))

    def test_quota_checked_before_duplicate(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'ws'
            workspace.mkdir()
            first = tmp / 'a.log'
            second = tmp / 'b.log'
            first.write_bytes(b'INFO\ta\n')
            second.write_bytes(b'INFO\tb\n')
            with RotationCollector(workspace, max_generations=2) as collector:
                collector.attach(first)
                collector.attach(second)
                link = tmp / 'link.log'
                os.link(first, link)
                with self.assertRaises(RotationError) as caught:
                    collector.attach(link)
                self.assertEqual(caught.exception.reason, RETENTION_FULL)

    def test_missing_source_does_not_consume_slot(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'ws'
            workspace.mkdir()
            with RotationCollector(workspace) as collector:
                with self.assertRaises(RotationError):
                    collector.attach(tmp / 'missing.log')
                log = tmp / 'a.log'
                log.write_bytes(b'INFO\ta\n')
                self.assertEqual(collector.attach(log), 0)
                self.assertEqual(collector.retained_generations, (0,))

    def test_line_and_event_limits_keep_cursor(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'ws'
            workspace.mkdir()
            log = tmp / 'a.log'
            log.write_bytes(b'INFO\tok\n')
            with RotationCollector(workspace, max_line=64,
                                   max_event_bytes=128) as collector:
                collector.attach(log)
                self.assertEqual(collector.scan(0), 0)
                append_bytes(log, b'x' * 65 + b'\n')
                with self.assertRaises(LogDiscontinuity):
                    collector.scan(0)
                # Repair the over-long line; the original cursor is reused.
                good = b'INFO\tok\n  short\n'
                with open(log, 'wb') as writer:
                    writer.write(good)
                # The continuation joins the pending event; the seal closes it.
                self.assertEqual(collector.scan(0), 0)
                self.assertEqual(collector.seal(0), 1)
                with self.assertRaises(RotationError) as caught:
                    collector.seal(0)
                self.assertEqual(caught.exception.reason, SEALED)

                # An event breaching max_event_bytes fails atomically too.
                other = tmp / 'b.log'
                other.write_bytes(b'ERROR\tbig\n')
                generation = collector.attach(other)
                collector.scan(generation)
                append_bytes(other, b'  ' + b'y' * 127 + b'\n')
                with self.assertRaises(LogDiscontinuity):
                    collector.scan(generation)
                self.assertEqual(collector._generations[generation].cursor,
                                 len(b'ERROR\tbig\n'))

    def test_empty_generation_releases_right_after_seal(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'ws'
            workspace.mkdir()
            log = tmp / 'a.log'
            log.write_bytes(b'')
            with RotationCollector(workspace, max_generations=2) as collector:
                generation = collector.attach(log)
                self.assertEqual(collector.seal(generation), 0)
                self.assertEqual(collector.retained_generations, ())
                self.assertIsNone(collector.read('audit'))
                self.assertIsNone(collector.read('alert'))
                self.assertEqual(collector.attach(log), 1)

    def test_ack_unknown_and_cross_lane_token_return_false(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            workspace = tmp / 'ws'
            workspace.mkdir()
            log = tmp / 'a.log'
            log.write_bytes(b'ERROR\tx\n')
            with RotationCollector(workspace) as collector:
                collector.attach(log)
                collector.scan(0)
                # The tail ERROR is only deliverable after the seal closes it.
                collector.seal(0)
                audit_token, _ = collector.read('audit')
                alert_token, _ = collector.read('alert')
                self.assertFalse(collector.ack('alert', audit_token))
                self.assertFalse(collector.ack('audit', alert_token))
                self.assertTrue(collector.ack('audit', audit_token))
                # Re-acknowledging a consumed token fails.
                self.assertFalse(collector.ack('audit', audit_token))


if __name__ == '__main__':
    unittest.main(verbosity=2)
