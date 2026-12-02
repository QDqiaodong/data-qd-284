"""Acceptance tests for build_seek_archive / read_seek_events.

Covers the item-1 walkthrough shape (four-event groups sharing a three-line
stack, a byte-identical duplicate, a multibyte event), JSON manifest reopen,
shuffled small batches, the whole-block quota boundary, shared-block requests,
corruption / short-read / OSError fault boundaries with recovery, build error
reasons and destination preservation, argument validation, and the Linux
32 MiB scale scene via seek_scale_worker.py.
"""
import hashlib
import json
import os
import random
import subprocess
import sys
import unittest
from tempfile import TemporaryDirectory

from seek_support import (
    BOUNDARY_QUOTA,
    BOUNDARY_ORDINALS,
    DUP_SOURCE_ORDINAL,
    MULTI_ORDINAL,
    SINGLE_ORDINAL,
    FaultRemote,
    build_small_fixture,
    make_source_reader,
)
from tail import (
    INVALID_LOG,
    READ_FAILED,
    WRITE_FAILED,
    SEEK_OK,
    SEEK_OVER_BUDGET,
    SEEK_UNAVAILABLE,
    SeekArchiveError,
    build_seek_archive,
    read_seek_events,
)

PROJECT = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(PROJECT, 'seek_scale_worker.py')
MIB = 1024 * 1024


def read_bytes(path):
    with open(path, 'rb') as handle:
        return handle.read()


def build_fixture_archive(test_case, tmp, blob=None, event_blobs=None,
                           name='archive.body', reader=None):
    """Build the small fixture archive and return (manifest_json, body)."""
    if blob is None:
        blob, event_blobs, _roles = build_small_fixture()
    if reader is None:
        reader, _stats = make_source_reader(blob)
    body_path = os.path.join(tmp, name)
    manifest = build_seek_archive(reader, body_path, size=len(blob))
    with open(body_path, 'rb') as handle:
        body = handle.read()
    manifest_rt = json.loads(json.dumps(manifest))
    return manifest_rt, manifest, body, blob, event_blobs


def reconstructed_event(body, manifest, ordinal):
    event = manifest['events'][ordinal]
    return b''.join(
        body[manifest['blocks'][bid]['offset']
            :manifest['blocks'][bid]['offset']
            + manifest['blocks'][bid]['size']]
        for bid in event['blocks'])


class BuildManifestTests(unittest.TestCase):
    def test_manifest_contract_and_every_original_byte(self):
        blob, event_blobs, roles = build_small_fixture()
        source_calls = []

        def source_read(offset, count):
            source_calls.append((offset, count))
            self.assertTrue(1 <= count <= 65536)
            self.assertTrue(0 <= offset and offset + count <= len(blob))
            return blob[offset:offset + count]

        with TemporaryDirectory() as tmp:
            body_path = os.path.join(tmp, 'seek.body')
            manifest = build_seek_archive(
                source_read, body_path, size=len(blob))

            # Compact JSON round trip is the documented reopen path.
            encoded = json.dumps(manifest, separators=(',', ':')).encode('utf-8')
            self.assertLessEqual(len(encoded), 2 * MIB)
            reopened = json.loads(encoded)

            body = read_bytes(body_path)
            self.assertEqual(len(body), manifest['body_size'])

            # Blocks compose the body exactly in zero-based block order.
            cursor = 0
            referenced = set()
            for bid, record in enumerate(reopened['blocks']):
                self.assertEqual(record['offset'], cursor)
                self.assertTrue(1 <= record['size'] <= 32 * 1024)
                self.assertEqual(
                    hashlib.sha256(body[cursor:cursor + record['size']])
                    .hexdigest(), record['sha256'])
                cursor += record['size']
            self.assertEqual(cursor, len(body))
            self.assertLessEqual(len(reopened['blocks']), 16384)

            # Events are ordinal ordered; 1-2 unique blocks each; every event
            # range and reconstructed bytes match the source exactly.
            self.assertEqual(len(reopened['events']), len(event_blobs))
            for ordinal, event in enumerate(reopened['events']):
                self.assertGreaterEqual(len(event['blocks']), 1)
                self.assertLessEqual(len(event['blocks']), 2)
                self.assertEqual(len(set(event['blocks'])),
                                 len(event['blocks']))
                for bid in event['blocks']:
                    referenced.add(bid)
                raw = reconstructed_event(body, reopened, ordinal)
                self.assertEqual(raw, event_blobs[ordinal])
                self.assertEqual(raw,
                                 blob[event['start']:event['end']])
            # Every block is referenced by at least one event.
            self.assertEqual(referenced, set(range(len(reopened['blocks']))))

            # Cumulative source request bytes never exceed size.
            self.assertEqual(sum(c for _o, c in source_calls), len(blob))

    def test_duplicate_event_keeps_distinct_ordinals_and_ranges(self):
        blob, event_blobs, _roles = build_small_fixture()
        with TemporaryDirectory() as tmp:
            m, _m0, body, _b, _eb = build_fixture_archive(
                self, tmp, blob, event_blobs)
            dup = m['events'][12]
            src = m['events'][DUP_SOURCE_ORDINAL]
            self.assertEqual(m['events'][12]['blocks'], src['blocks'])
            self.assertNotEqual(dup['start'], src['start'])
            self.assertNotEqual(dup['end'], src['end'])
            self.assertEqual(
                reconstructed_event(body, m, 12),
                reconstructed_event(body, m, DUP_SOURCE_ORDINAL))
            # The shared three-line stack is one block used by four events
            # of group 0 plus the duplicate: block fan-in is real.
            stack_bid = m['events'][1]['blocks'][1]
            users = [i for i, ev in enumerate(m['events'])
                     if stack_bid in ev['blocks']]
            self.assertEqual(sorted(users), [0, 1, 2, 3, 12])

    def test_multibyte_event_round_trips_byte_for_byte(self):
        blob, event_blobs, _roles = build_small_fixture()
        with TemporaryDirectory() as tmp:
            m, _m0, body, _b, _eb = build_fixture_archive(
                self, tmp, blob, event_blobs)
            multi = m['events'][MULTI_ORDINAL]
            self.assertIn('多字节'.encode('utf-8'),
                          reconstructed_event(body, m, MULTI_ORDINAL))
            self.assertEqual(
                reconstructed_event(body, m, MULTI_ORDINAL),
                event_blobs[MULTI_ORDINAL])
            results = read_seek_events(
                m, lambda o, c: body[o:o + c], [MULTI_ORDINAL],
                max_bytes=4 * MIB)
            self.assertEqual(results[0][1], SEEK_OK)
            self.assertEqual(results[0][2], event_blobs[MULTI_ORDINAL])

    def test_shuffled_small_batches_deliver_every_event(self):
        blob, event_blobs, _roles = build_small_fixture()
        with TemporaryDirectory() as tmp:
            m, _m0, body, _b, _eb = build_fixture_archive(
                self, tmp, blob, event_blobs)
            remote = FaultRemote(body, m)
            rng = random.Random(20241202)
            ordinals = list(range(len(event_blobs)))
            rng.shuffle(ordinals)
            # Split into shuffled batches of at most 8.
            for start in range(0, len(ordinals), 8):
                batch = tuple(ordinals[start:start + 8])
                results = read_seek_events(m, remote.read_at, batch,
                                           max_bytes=4 * MIB)
                self.assertEqual([r[0] for r in results], list(batch))
                for ordinal, status, data in results:
                    self.assertEqual(status, SEEK_OK)
                    self.assertEqual(data, event_blobs[ordinal])
            # Unlimited quota touched every unique block exactly once per
            # call; across the several calls there are no extra ranges.
            self.assertTrue(remote.calls)
            for offset, count in remote.calls:
                self.assertEqual(remote.block_id_for(offset, count) is not None,
                                 True)


class BuildErrorTests(unittest.TestCase):
    def _good_target(self, tmp):
        blob, event_blobs, _roles = build_small_fixture()
        target = os.path.join(tmp, 'existing.archive')
        reader, _stats = make_source_reader(blob)
        manifest = build_seek_archive(reader, target, size=len(blob))
        return target, read_bytes(target), manifest

    def test_half_line_raises_invalid_log_and_keeps_target(self):
        with TemporaryDirectory() as tmp:
            target, good_body, _m = self._good_target(tmp)
            bad = b'INFO\tgood complete event\n  a continuation\n' \
                  b'INFO\thalf header without newline'
            reader, _stats = make_source_reader(bad)
            with self.assertRaises(SeekArchiveError) as caught:
                build_seek_archive(reader, target, size=len(bad))
            self.assertEqual(caught.exception.reason, INVALID_LOG)
            self.assertEqual(read_bytes(target), good_body)
            leftovers = [n for n in os.listdir(tmp)
                          if n.startswith('.seek-archive-')]
            self.assertEqual(leftovers, [])

    def test_malformed_lines_and_limits_are_invalid_log(self):
        cases = {
            'orphan continuation at start': b'  orphan stack line\n',
            'bad header': b'this is not a header at all\n',
            # 4,098-byte physical line: exceeds the 4,096 cap.
            'oversized line': b'INFO\t' + b'x' * 4092 + b'\n',
            # Header plus four exactly-4,096-byte continuation lines whose
            # union pushes the event past the 16,384-byte cap.
            'oversized event': (
                b'INFO\tbig\n'
                + (b'  ' + b'c' * (4096 - 3) + b'\n') * 4),
            'bad utf8': b'INFO\t\xff\xfe bad utf8\n',
        }
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'a.body')
            for name, bad in cases.items():
                reader, _stats = make_source_reader(bad)
                with self.assertRaises(SeekArchiveError) as caught:
                    build_seek_archive(reader, target, size=len(bad))
                self.assertEqual(caught.exception.reason, INVALID_LOG, name)
                self.assertFalse(os.path.exists(target), name)

            # A single LF is a complete but syntactically illegal empty line.
            reader, _stats = make_source_reader(b'\n')
            with self.assertRaises(SeekArchiveError) as caught:
                build_seek_archive(reader, target, size=1)
            self.assertEqual(caught.exception.reason, INVALID_LOG)

    def test_header_limit_breach_is_invalid_log(self):
        # 8193 header-only events exceed the 8,192 header contract.
        blob = b''.join(b'INFO\tevent %05d\n' % i for i in range(8193))
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'a.body')
            reader, _stats = make_source_reader(blob)
            with self.assertRaises(SeekArchiveError) as caught:
                build_seek_archive(reader, target, size=len(blob))
            self.assertEqual(caught.exception.reason, INVALID_LOG)

    def test_source_oserror_and_short_read_are_read_failed(self):
        blob, _eb, _r = build_small_fixture()
        with TemporaryDirectory() as tmp:
            target, good_body, _m = self._good_target(tmp)

            fail_reader, _stats = make_source_reader(
                blob, fail_at=40)
            with self.assertRaises(SeekArchiveError) as caught:
                build_seek_archive(fail_reader, target, size=len(blob))
            self.assertEqual(caught.exception.reason, READ_FAILED)
            self.assertEqual(read_bytes(target), good_body)

            short_reader, _stats = make_source_reader(
                blob, short_at=40)
            with self.assertRaises(SeekArchiveError) as caught:
                build_seek_archive(short_reader, target, size=len(blob))
            self.assertEqual(caught.exception.reason, READ_FAILED)
            self.assertEqual(read_bytes(target), good_body)
            leftovers = [n for n in os.listdir(tmp)
                          if n.startswith('.seek-archive-')]
            self.assertEqual(leftovers, [])

    def test_short_read_at_explicit_position_in_multichunk_source(self):
        # >64 KiB valid log so the fault lands inside a later 64 KiB request.
        blob = b''.join(b'INFO\tevent number %05d line\n' % i
                        for i in range(6000))
        self.assertGreater(len(blob), 65536)
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'a.body')
            reader, stats = make_source_reader(blob, short_at=70000)
            with self.assertRaises(SeekArchiveError) as caught:
                build_seek_archive(reader, target, size=len(blob))
            self.assertEqual(caught.exception.reason, READ_FAILED)
            self.assertFalse(os.path.exists(target))
            self.assertGreater(stats['requests'], 1)

    def test_write_failures_are_write_failed_and_cleaned(self):
        blob, _eb, _r = build_small_fixture()
        reader, _stats = make_source_reader(blob)
        with TemporaryDirectory() as tmp:
            # Parent directory does not exist.
            missing_parent = os.path.join(tmp, 'no-such-dir', 'a.body')
            with self.assertRaises(SeekArchiveError) as caught:
                build_seek_archive(reader, missing_parent, size=len(blob))
            self.assertEqual(caught.exception.reason, WRITE_FAILED)

            # Destination is an existing directory: atomic replace cannot
            # swap a file over a directory.
            adir = os.path.join(tmp, 'destination-dir')
            os.mkdir(adir)
            reader2, _ = make_source_reader(blob)
            with self.assertRaises(SeekArchiveError) as caught:
                build_seek_archive(reader2, adir, size=len(blob))
            self.assertEqual(caught.exception.reason, WRITE_FAILED)
            self.assertTrue(os.path.isdir(adir))
            leftovers = [n for n in os.listdir(tmp)
                          if n.startswith('.seek-archive-')]
            self.assertEqual(leftovers, [])

    def test_illegal_build_arguments_raise_value_error(self):
        blob, _eb, _r = build_small_fixture()
        reader, _ = make_source_reader(blob)
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'a.body')
            for bad_size in (0, -1, 64 * MIB + 1, True, '32', None):
                with self.assertRaises(ValueError):
                    build_seek_archive(reader, target, size=bad_size)
            with self.assertRaises(ValueError):
                build_seek_archive('not callable', target, size=len(blob))
            with self.assertRaises(ValueError):
                build_seek_archive(reader, 12345, size=len(blob))


class BudgetAndFaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.blob, self.event_blobs, _roles = build_small_fixture()
        self.body_path = os.path.join(self.tmp.name, 'seek.body')
        reader, _stats = make_source_reader(self.blob)
        manifest = build_seek_archive(reader, self.body_path,
                                      size=len(self.blob))
        self.body = read_bytes(self.body_path)
        self.m = json.loads(json.dumps(manifest))
        self.remote = FaultRemote(self.body, self.m)
        # Block used by ordinal 1's stack (blocks order = [header, cont]).
        self.stack_bid = self.m['events'][1]['blocks'][1]
        self.header_bid = self.m['events'][1]['blocks'][0]
        self.single_bid = self.m['events'][SINGLE_ORDINAL]['blocks'][0]

    def _call(self, ordinals=BOUNDARY_ORDINALS, quota=BOUNDARY_QUOTA,
              remote=None):
        remote = remote or self.remote
        return read_seek_events(self.m, remote.read_at, ordinals,
                                max_bytes=quota)

    def test_boundary_admits_one_rejects_by_one_byte_and_shares(self):
        results = self._call()
        by_ordinal = {o: (s, d) for o, s, d in results}
        self.assertEqual([r[0] for r in results], list(BOUNDARY_ORDINALS))
        self.assertEqual(by_ordinal[1][0], SEEK_OK)
        self.assertEqual(by_ordinal[5][0], SEEK_OVER_BUDGET)
        self.assertIsNone(by_ordinal[5][1])
        self.assertEqual(by_ordinal[12][0], SEEK_OK)   # duplicate shares 1
        self.assertEqual(by_ordinal[14][0], SEEK_OK)  # independent small
        self.assertEqual(by_ordinal[1][1], self.event_blobs[1])
        self.assertEqual(by_ordinal[12][1], self.event_blobs[12])
        self.assertEqual(by_ordinal[14][1], self.event_blobs[SINGLE_ORDINAL])

        # Only the reserved whole blocks were requested, each exactly once.
        reserved = set(self.m['events'][1]['blocks'])
        reserved.update(self.m['events'][12]['blocks'])
        reserved.add(self.single_bid)
        self.assertEqual(set(self.remote.call_block_ids()), reserved)
        self.assertEqual(sorted(self.remote.call_block_ids()),
                         sorted(reserved))
        self.assertEqual(len(self.remote.calls), len(reserved))
        expected_bytes = sum(self.m['blocks'][b]['size'] for b in reserved)
        self.assertEqual(sum(c for _o, c in self.remote.calls),
                         expected_bytes)
        # The rejected event 5's blocks never appear.
        event5_blocks = set(self.m['events'][5]['blocks'])
        self.assertTrue(event5_blocks.isdisjoint(self.remote.call_block_ids()))

    def test_full_quota_requests_every_needed_block_once(self):
        remote = FaultRemote(self.body, self.m)
        results = read_seek_events(self.m, remote.read_at,
                                  BOUNDARY_ORDINALS, max_bytes=4 * MIB)
        self.assertTrue(all(s == SEEK_OK for _o, s, _d in results))
        union = set()
        for ordinal in BOUNDARY_ORDINALS:
            union.update(self.m['events'][ordinal]['blocks'])
        self.assertEqual(sorted(remote.call_block_ids()), sorted(union))
        # Every block (including the pair shared by ordinals 1 and 12) once.
        self.assertEqual(len(remote.calls), len(union))
        self.assertEqual(len(set(remote.call_block_ids())), len(union))
        for (o, c), bid in zip(remote.calls, remote.call_block_ids()):
            record = self.m['blocks'][bid]
            self.assertEqual((o, c), (record['offset'], record['size']))

    def test_zero_quota_rejects_everything_without_requests(self):
        def forbidden(o, c):
            raise AssertionError('no remote request allowed at quota 0')
        results = read_seek_events(self.m, forbidden, [0, 1, 2], max_bytes=0)
        self.assertEqual(results, ((0, SEEK_OVER_BUDGET, None),
                                   (1, SEEK_OVER_BUDGET, None),
                                   (2, SEEK_OVER_BUDGET, None)))

    def test_validation_happens_before_any_request(self):
        def forbidden(o, c):
            raise AssertionError('remote must not be called')
        good = [0]
        bad_ordinals = [
            [], [0] * 0, list(range(65)), [9999], [-1], [True],
            [0, 0], [1, 'x'], 'not-a-sequence',
        ]
        for ordinals in bad_ordinals:
            with self.assertRaises(ValueError):
                read_seek_events(self.m, forbidden, ordinals, max_bytes=1024)
        for quota in (-1, 4 * MIB + 1, True, '1024', None):
            with self.assertRaises(ValueError):
                read_seek_events(self.m, forbidden, good, max_bytes=quota)
        with self.assertRaises(ValueError):
            read_seek_events(self.m, None, good, max_bytes=1024)
        with self.assertRaises(ValueError):
            read_seek_events('not-a-manifest', forbidden, good,
                             max_bytes=1024)

    def test_64_distinct_ordinals_accepted(self):
        # Build a manifest with 70 header-only events for the count boundary.
        blob = b''.join(b'INFO\theader-only event %03d\n' % i
                        for i in range(70))
        with TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'h.body')
            reader, _ = make_source_reader(blob)
            manifest = build_seek_archive(reader, path, size=len(blob))
            body = read_bytes(path)
            remote = FaultRemote(body, manifest)
            ordinals = tuple(range(64))
            results = read_seek_events(json.loads(json.dumps(manifest)),
                                       remote.read_at, ordinals,
                                       max_bytes=4 * MIB)
            self.assertEqual(len(results), 64)
            self.assertTrue(all(s == SEEK_OK for _o, s, _d in results))

    def test_corrupt_block_last_byte_flips_dependents_to_unavailable(self):
        # Clean baseline request set for the tight batch.
        baseline = self._call()
        self.assertEqual([s for _o, s, _d in baseline],
                         [SEEK_OK, SEEK_OVER_BUDGET, SEEK_OK, SEEK_OK])
        baseline_calls = list(self.remote.calls)

        self.remote.corrupt_block_last_byte(self.stack_bid)
        self.remote.calls.clear()
        results = self._call()
        by_ordinal = {o: (s, d) for o, s, d in results}
        # Ordinals 1 and 12 both need the corrupted stack block.
        self.assertEqual(by_ordinal[1][0], SEEK_UNAVAILABLE)
        self.assertIsNone(by_ordinal[1][1])
        self.assertEqual(by_ordinal[12][0], SEEK_UNAVAILABLE)
        self.assertIsNone(by_ordinal[12][1])
        # The over-budget decision is unchanged.
        self.assertEqual(by_ordinal[5][0], SEEK_OVER_BUDGET)
        # The independent single-header event stays byte-correct.
        self.assertEqual(by_ordinal[14][0], SEEK_OK)
        self.assertEqual(by_ordinal[14][1], self.event_blobs[SINGLE_ORDINAL])
        # The actual request ranges are unchanged from the clean run.
        self.assertEqual(self.remote.calls, baseline_calls)

    def test_short_read_and_oserror_share_fault_boundary_then_recover(self):
        for fault in ('short', 'oserror'):
            self.remote.clear_faults()
            self.remote.calls.clear()
            if fault == 'short':
                self.remote.set_short_read(self.stack_bid)
            else:
                self.remote.set_oserror(self.stack_bid)
            results = self._call()
            by_ordinal = {o: s for o, s, _d in results}
            self.assertEqual(by_ordinal[1], SEEK_UNAVAILABLE, fault)
            self.assertEqual(by_ordinal[12], SEEK_UNAVAILABLE, fault)
            self.assertEqual(by_ordinal[5], SEEK_OVER_BUDGET, fault)
            self.assertEqual(by_ordinal[14], SEEK_OK, fault)
            # The faulted block was still requested as one whole range.
            self.assertIn((self.m['blocks'][self.stack_bid]['offset'],
                           self.m['blocks'][self.stack_bid]['size']),
                          self.remote.calls)

        # Remove every fault and repair the backing: the original query and
        # manifest recover the admitted events with the same tight quota.
        self.remote.clear_faults()
        results = self._call()
        by_ordinal = {o: (s, d) for o, s, d in results}
        self.assertEqual(by_ordinal[1][0], SEEK_OK)
        self.assertEqual(by_ordinal[1][1], self.event_blobs[1])
        self.assertEqual(by_ordinal[12][0], SEEK_OK)
        self.assertEqual(by_ordinal[14][0], SEEK_OK)
        self.assertEqual(by_ordinal[5][0], SEEK_OVER_BUDGET)

    def test_header_block_failure_only_hits_its_dependents(self):
        self.remote.set_oserror(self.header_bid)
        results = self._call()
        by_ordinal = {o: s for o, s, _d in results}
        # header_bid is ordinal 1's header and (via the duplicate) ordinal 12's.
        self.assertEqual(by_ordinal[1], SEEK_UNAVAILABLE)
        self.assertEqual(by_ordinal[12], SEEK_UNAVAILABLE)
        self.assertEqual(by_ordinal[14], SEEK_OK)
        self.assertEqual(by_ordinal[5], SEEK_OVER_BUDGET)

    def test_admission_not_reallocated_after_fetch_failure(self):
        # Even when a fetch fails, the over-budget event stays over budget and
        # no extra block requests are issued beyond the reserved set.
        self.remote.set_oserror(self.stack_bid)
        self._call()
        reserved = set(self.m['events'][1]['blocks'])
        reserved.update(self.m['events'][12]['blocks'])
        reserved.add(self.single_bid)
        self.assertEqual(set(self.remote.call_block_ids()), reserved)


class ScaleWorkerTests(unittest.TestCase):
    def test_32_mib_scale_scene_budgets(self):
        with TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, '-I', WORKER, tmp],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                check=False, timeout=180)
            output = proc.stdout.decode('utf-8', 'replace')
            if proc.returncode != 0:
                self.fail('scale worker failed:\n%s\n%s'
                          % (output, proc.stderr.decode('utf-8', 'replace')))
            metrics = {}
            for line in output.splitlines():
                if line.startswith('METRIC '):
                    for token in line[len('METRIC '):].split():
                        key, value = token.split('=', 1)
                        metrics[key] = value
            self.assertEqual(metrics.get('scale_ok'), '1', output)
            self.assertEqual(int(metrics['source_size']), 32 * MIB)
            self.assertEqual(int(metrics['source_read_bytes']), 32 * MIB)
            self.assertEqual(int(metrics['source_requests']), 512)
            self.assertLessEqual(
                (int(metrics['archive_bytes'])
                 + int(metrics['manifest_bytes'])) / (32 * MIB), 0.52)
            self.assertLessEqual(int(metrics['rss_delta_kib']),
                                 24 * 1024)
            self.assertEqual(int(metrics['events']), 4096)
            self.assertEqual(int(metrics['blocks']), 5120)
            self.assertEqual(int(metrics['sample_requests']), 24)
            self.assertEqual(int(metrics['sample_bytes']), 98304)


if __name__ == '__main__':
    unittest.main(verbosity=2)
