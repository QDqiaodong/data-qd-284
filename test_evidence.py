"""Acceptance tests for scan_coverage / export_evidence on damaged snapshots."""
import os
import resource
import unittest
from tempfile import TemporaryDirectory

from tail import (
    EVIDENCE_INCOMPLETE,
    EVIDENCE_OVER_BUDGET,
    EVIDENCE_WRITTEN,
    INCIDENT_CLOSED,
    INCIDENT_INTERRUPTED,
    INCIDENT_MISSING,
    INCIDENT_OPEN,
    INVALID_LOG,
    READ_FAILED,
    WRITE_FAILED,
    EvidenceError,
    export_evidence,
    scan_coverage,
)


def make_reader(blob, *, fail_at=None, short_at=None, max_request=65536):
    """Build a read_at closure over an immutable in-memory snapshot.

    ``fail_at`` / ``short_at`` name a trusted source position; the request
    that covers that position fails or returns a short response.
    """
    stats = {'requests': 0, 'bytes': 0, 'peak': 0}

    def read_at(offset, count):
        stats['requests'] += 1
        stats['bytes'] += count
        stats['peak'] = max(stats['peak'], count)
        assert 1 <= count <= max_request, (offset, count)
        assert offset + count <= len(blob), (offset, count, len(blob))
        if fail_at is not None and offset <= fail_at < offset + count:
            raise OSError('injected read failure at %d' % fail_at)
        if short_at is not None and offset <= short_at < offset + count:
            return blob[offset:offset + max(1, count // 2)]
        return blob[offset:offset + count]

    return read_at, stats


def assert_never_reads_damage(test_case, blob, damaged):
    seen = []

    def read_at(offset, count):
        for start, end in damaged:
            test_case.assertFalse(
                offset < end and offset + count > start,
                'request %d:%d overlaps damage %r' % (offset, offset + count,
                                                       (start, end)))
        seen.append((offset, count))
        return blob[offset:offset + count]

    return read_at, seen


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
    def test_damaged_vs_lossless_same_snapshot(self):
        # Layout:
        #   ERROR\tBEGIN alpha\n           complete, trusted
        #   INFO\tmiddle event\n  cut...   event whose continuation is damaged
        #   <damaged>ERROR\tBEGIN shadow\n shadow bytes sit before the first
        #                                   trusted newline after the damage
        #   INFO\tEND alpha\n              complete after resync
        head = b'ERROR\tBEGIN alpha\n'
        middle = b'INFO\tmiddle\n  cont-'
        shadow = b'ERROR\tBEGIN shadow\n'
        tail = b'INFO\tEND alpha\n'
        damage_start = len(head) + len(middle)
        damage_end = damage_start + len(shadow)
        blob = head + middle + shadow + tail
        damaged = ((damage_start, damage_end),)

        read_at, seen = assert_never_reads_damage(self, blob, damaged)
        unknown = scan_coverage(read_at, size=len(blob), damaged=damaged)

        # The cut event is unknown from its header up to the first trusted
        # header after resync; shadow bytes and damaged bytes stay unknown.
        middle_start = len(head)
        end_alpha_start = damage_end
        self.assertEqual(unknown, ((middle_start, end_alpha_start),))
        # No request ever touched damaged bytes.
        self.assertTrue(seen)

        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'evidence.bin')

            # Damaged snapshot: alpha is interrupted, shadow never had a
            # trusted BEGIN; the destination is never created.
            reader, _stats = make_reader(blob)
            result = export_evidence(
                reader, target, size=len(blob), damaged=damaged,
                incident_ids=('alpha', 'shadow'), max_bytes=1024)
            self.assertEqual(result['status'], EVIDENCE_INCOMPLETE)
            self.assertEqual(result['incidents'],
                             {'alpha': INCIDENT_INTERRUPTED,
                              'shadow': INCIDENT_MISSING})
            self.assertEqual(result['spans'], ())
            self.assertEqual(result['size'], 0)
            self.assertEqual(result['unknown'], unknown)
            self.assertFalse(os.path.exists(target))

            # The same bytes without damage: alpha is publishable and the
            # output is byte-identical to the BEGIN..END source range.
            clean_reader, stats = make_reader(blob)
            result = export_evidence(
                clean_reader, target, size=len(blob), damaged=(),
                incident_ids=('alpha',), max_bytes=1024)
            self.assertEqual(result['status'], EVIDENCE_WRITTEN)
            self.assertEqual(result['incidents'], {'alpha': INCIDENT_CLOSED})
            self.assertEqual(result['unknown'], ())
            self.assertEqual(result['spans'], ((0, len(blob)),))
            self.assertEqual(result['size'], len(blob))
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), blob)
            self.assertLessEqual(stats['peak'], 65536)

            # Paired markers alone cannot prove anything once damage sits
            # between them: re-running on the damaged snapshot preserves the
            # previously published file.
            reader2, _ = make_reader(blob)
            result = export_evidence(
                reader2, target, size=len(blob), damaged=damaged,
                incident_ids=('alpha',), max_bytes=1024)
            self.assertEqual(result['status'], EVIDENCE_INCOMPLETE)
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), blob)


class ScenarioTwoTests(unittest.TestCase):
    def test_latest_disposition_overlap_budget_and_retry(self):
        first_begin = b'ERROR\tBEGIN alpha\n'
        first_end = b'INFO\tEND alpha\n'
        second_begin = b'ERROR\tBEGIN alpha\n'
        beta_begin = b'ERROR\tBEGIN beta\n'
        shared = b'INFO\tshared detail\n  with continuation\n'
        alpha_end = b'INFO\tEND alpha\n  alpha tail frame\n'
        beta_end = b'INFO\tEND beta\n'
        parts = [first_begin, first_end, second_begin, beta_begin, shared,
                 alpha_end, beta_end]
        offsets = []
        position = 0
        for part in parts:
            offsets.append((position, position + len(part)))
            position += len(part)
        blob = b''.join(parts)
        size = len(blob)

        alpha_start = offsets[2][0]
        beta_start = offsets[3][0]
        alpha_finish = offsets[5][1]
        beta_finish = offsets[6][1]
        expected_union = (alpha_start, beta_finish)
        union_size = beta_finish - alpha_start
        expected_bytes = blob[alpha_start:beta_finish]

        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'evidence.bin')
            placeholder = b'previous publication\n'
            with open(target, 'wb') as handle:
                handle.write(placeholder)

            reader, stats = make_reader(blob)
            result = export_evidence(
                reader, target, size=size, damaged=(),
                incident_ids=('alpha', 'beta'), max_bytes=union_size)
            self.assertEqual(result['status'], EVIDENCE_WRITTEN)
            self.assertEqual(result['incidents'],
                             {'alpha': INCIDENT_CLOSED, 'beta': INCIDENT_CLOSED})
            self.assertEqual(result['spans'], (expected_union,))
            self.assertEqual(result['size'], union_size)
            with open(target, 'rb') as handle:
                published = handle.read()
            self.assertEqual(published, expected_bytes)
            # The END event's continuation line is part of the raw evidence.
            self.assertIn(alpha_end, published)
            self.assertTrue(published.endswith(beta_end))

            # One byte less: over_budget, spans still reported, the previously
            # published file is retained, and no earlier alpha is used as a
            # fallback.
            reader2, _ = make_reader(blob)
            result = export_evidence(
                reader2, target, size=size, damaged=(),
                incident_ids=('alpha', 'beta'), max_bytes=union_size - 1)
            self.assertEqual(result['status'], EVIDENCE_OVER_BUDGET)
            self.assertEqual(result['spans'], (expected_union,))
            self.assertEqual(result['size'], union_size)
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), expected_bytes)
            self.assertEqual(os.listdir(tmp), [os.path.basename(target)])

            # A trustworthy-position OSError becomes read_failed, and no temp
            # file is left behind. The fault triggers inside the scan lane.
            reader3, _ = make_reader(blob, fail_at=beta_start + 4)
            with self.assertRaises(EvidenceError) as caught:
                export_evidence(
                    reader3, target, size=size, damaged=(),
                    incident_ids=('alpha', 'beta'), max_bytes=union_size)
            self.assertEqual(caught.exception.reason, READ_FAILED)
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), expected_bytes)
            self.assertEqual(sorted(os.listdir(tmp)),
                             [os.path.basename(target)])

            # A short read is likewise a contract failure.
            reader4, _ = make_reader(blob, short_at=alpha_start + 4)
            with self.assertRaises(EvidenceError) as caught:
                export_evidence(
                    reader4, target, size=size, damaged=(),
                    incident_ids=('alpha', 'beta'), max_bytes=union_size)
            self.assertEqual(caught.exception.reason, READ_FAILED)
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), expected_bytes)
            self.assertEqual(sorted(os.listdir(tmp)),
                             [os.path.basename(target)])

            # After the fault is removed, the identical call retries cleanly.
            reader5, stats5 = make_reader(blob)
            result = export_evidence(
                reader5, target, size=size, damaged=(),
                incident_ids=('alpha', 'beta'), max_bytes=union_size)
            self.assertEqual(result['status'], EVIDENCE_WRITTEN)
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), expected_bytes)
            self.assertEqual(sorted(os.listdir(tmp)),
                             [os.path.basename(target)])
            # Scan reads each trusted byte once; publication reads the union.
            self.assertEqual(stats5['bytes'], size + union_size)
            self.assertLessEqual(stats5['peak'], 65536)


class ScenarioThreeTests(unittest.TestCase):
    def test_large_snapshot_resources_and_lost_coverage(self):
        # Build a ~48 MiB source: one huge closed alpha, an interrupted alpha,
        # then a narrow overlapping alpha/beta window.
        # Bulk body: 8,192-byte events (four 2,048-byte lines) keep the header
        # count well below the 8,192 header cap while filling ~48 MiB.
        bulk_header = (b'ERROR\tbulk '
                       + b'h' * (2048 - len(b'ERROR\tbulk \n')) + b'\n')
        bulk_cont = b' ' + b'c' * (2048 - 2) + b'\n'
        self.assertEqual(len(bulk_header), 2048)
        self.assertEqual(len(bulk_cont), 2048)
        bulk_unit = bulk_header + bulk_cont * 3
        target_bulk = 48 * 1024 * 1024 - 32 * 1024
        big_count = target_bulk // len(bulk_unit)
        bulk = bulk_unit * big_count
        self.assertLessEqual(big_count, 8192 - 8)
        prefix = b'ERROR\tBEGIN alpha\n'
        huge_end = b'INFO\tEND alpha\n'
        interrupted_begin = b'ERROR\tBEGIN alpha\n'
        cut_line = b'INFO\tcut here-'
        damage = b'Z' * 64
        narrow_alpha_begin = b'ERROR\tBEGIN alpha\n'
        narrow_beta_begin = b'ERROR\tBEGIN beta\n'
        narrow_body = b'WARN\tnarrow window\n  frame\n'
        narrow_alpha_end = b'INFO\tEND alpha\n'
        narrow_beta_end = b'INFO\tEND beta\n'
        blob = (prefix + bulk + huge_end + interrupted_begin + cut_line
                + damage + narrow_alpha_begin + narrow_beta_begin
                + narrow_body + narrow_alpha_end + narrow_beta_end)
        size = len(blob)
        self.assertGreaterEqual(size, 47 * 1024 * 1024)
        damage_start = len(prefix) + len(bulk) + len(huge_end)
        damage_start += len(interrupted_begin) + len(cut_line)
        damaged = ((damage_start, damage_start + len(damage)),)
        trusted_size = size - len(damage)

        narrow_start = damage_start + len(damage)
        window_start = narrow_start
        window_end = size
        window_size = window_end - window_start
        expected = blob[window_start:window_end]

        baseline = peak_rss_kib()
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'evidence.bin')
            reader, stats = make_reader(blob)
            result = export_evidence(
                reader, target, size=size, damaged=damaged,
                incident_ids=('alpha', 'beta'), max_bytes=1024 * 1024)
            rss_delta = peak_rss_kib() - baseline
            self.assertEqual(result['status'], EVIDENCE_WRITTEN)
            self.assertEqual(result['incidents'],
                             {'alpha': INCIDENT_CLOSED, 'beta': INCIDENT_CLOSED})
            self.assertEqual(result['spans'],
                             ((window_start, window_end),))
            self.assertEqual(result['size'], window_size)
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), expected)
            # Scan budget: only trustworthy bytes; publish budget: the union.
            self.assertEqual(stats['bytes'], trusted_size + window_size)
            self.assertLessEqual(stats['peak'], 65536)
            self.assertLessEqual(rss_delta, 16 * 1024)
            print('\n[evidence] source=%d MiB trusted=%d MiB published=%d bytes '
                  'read_requests=%d read_bytes=%d peak_request=%d '
                  'rss_peak_delta=%d KiB'
                  % (size // (1024 * 1024), trusted_size // (1024 * 1024),
                     window_size, stats['requests'], stats['bytes'],
                     stats['peak'], rss_delta))

            # Remove trustworthy coverage of the final BEGIN alpha: extend the
            # damaged region across the BEGIN alpha line so no trustworthy
            # header can resync before the beta header. Pairing must then be
            # refused while the previously published file stays readable.
            begin_span_end = narrow_start + len(narrow_alpha_begin)
            damaged2 = ((damage_start, begin_span_end),)
            reader2, _ = make_reader(blob)
            result2 = export_evidence(
                reader2, target, size=size, damaged=damaged2,
                incident_ids=('alpha', 'beta'), max_bytes=1024 * 1024)
            self.assertEqual(result2['status'], EVIDENCE_INCOMPLETE)
            self.assertEqual(result2['incidents']['alpha'],
                             INCIDENT_INTERRUPTED)
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), expected)


class CoverageSemanticsTests(unittest.TestCase):
    def test_empty_snapshot(self):
        reader, stats = make_reader(b'')
        self.assertEqual(scan_coverage(reader, size=0, damaged=()), ())
        self.assertEqual(stats['requests'], 0)

    def test_adjacent_unknown_ranges_merge(self):
        blob = b'INFO\tone\nBAD\nINFO\ttwo\n'
        # BAD is a malformed complete line in a trusted region.
        with self.assertRaises(EvidenceError) as caught:
            scan_coverage(make_reader(blob)[0], size=len(blob), damaged=())
        self.assertEqual(caught.exception.reason, INVALID_LOG)

    def test_damage_merges_with_cut_event_and_resync_lines(self):
        head = b'ERROR\tBEGIN alpha\n'
        middle = b'WARN\tcut\n  partial'
        junk = (b'  orphan continuation after damage\n'
                b'plain debris without a level header\n')
        good = b'ERROR\tBEGIN beta\nINFO\tEND beta\n'
        damage_start = len(head) + len(middle)
        damage_end = damage_start + 4
        blob = head + middle + b'ZZZZ' + junk + good
        damaged = ((damage_start, damage_end),)
        reader, seen = assert_never_reads_damage(self, blob, damaged)
        unknown = scan_coverage(reader, size=len(blob), damaged=damaged)
        # From the cut event header through the last pre-header resync line;
        # the damaged bytes and both debris lines merge into one region.
        self.assertEqual(unknown,
                         ((len(head), damage_end + len(junk)),))

    def test_half_line_eof_makes_event_unknown(self):
        blob = b'ERROR\tevent\n  frame\nINFO\tno newline'
        unknown = scan_coverage(make_reader(blob)[0], size=len(blob),
                                damaged=())
        self.assertEqual(unknown, ((0, len(blob)),))

    def test_clean_complete_line_eof_is_known(self):
        blob = b'ERROR\tevent\n  frame\n'
        self.assertEqual(scan_coverage(make_reader(blob)[0],
                                       size=len(blob), damaged=()), ())

    def test_orphan_continuation_at_source_start_is_invalid(self):
        blob = b'  orphan\nINFO\tx\n'
        with self.assertRaises(EvidenceError) as caught:
            scan_coverage(make_reader(blob)[0], size=len(blob), damaged=())
        self.assertEqual(caught.exception.reason, INVALID_LOG)

    def test_invalid_utf8_in_trusted_region_is_invalid(self):
        blob = b'INFO\tx\n' + b'\xff\xfe\n' + b'INFO\ty\n'
        with self.assertRaises(EvidenceError) as caught:
            scan_coverage(make_reader(blob)[0], size=len(blob), damaged=())
        self.assertEqual(caught.exception.reason, INVALID_LOG)

    def test_overlong_line_is_invalid(self):
        # 4,096-byte cap includes the newline; this line is 4,097.
        blob = b'INFO\t' + b'x' * 4091 + b'\n'
        self.assertEqual(len(blob), 4097)
        with self.assertRaises(EvidenceError) as caught:
            scan_coverage(make_reader(blob)[0], size=len(blob), damaged=())
        self.assertEqual(caught.exception.reason, INVALID_LOG)

    def test_overlong_event_is_invalid(self):
        lines = [b'ERROR\thead\n'] + [b'  c\n'] * 8192
        blob = b''.join(lines)
        with self.assertRaises(EvidenceError) as caught:
            scan_coverage(make_reader(blob)[0], size=len(blob), damaged=())
        self.assertEqual(caught.exception.reason, INVALID_LOG)

    def test_header_limit_is_invalid(self):
        blob = b'INFO\tx\n' * 8193
        with self.assertRaises(EvidenceError) as caught:
            scan_coverage(make_reader(blob)[0], size=len(blob), damaged=())
        self.assertEqual(caught.exception.reason, INVALID_LOG)

    def test_damage_at_very_end_keeps_complete_events_known(self):
        good = b'INFO\tcomplete\n'
        blob = good + b'ABC'
        damaged = ((len(good), len(blob)),)
        reader, seen = assert_never_reads_damage(self, blob, damaged)
        unknown = scan_coverage(reader, size=len(blob), damaged=damaged)
        self.assertEqual(unknown, ((len(good), len(blob)),))

    def test_damage_across_two_runs_without_newline(self):
        first = b'INFO\trun one no newline'
        second = b' still no newline\nINFO\tafter\n'
        damage_start = len(first)
        damage_end = damage_start + 3
        blob = first + b'ZZZ' + second
        damaged = ((damage_start, damage_end),)
        unknown = scan_coverage(make_reader(blob)[0], size=len(blob),
                                damaged=damaged)
        # Both fragments belong to one unknown region ending at the header.
        header_start = damage_end + second.index(b'INFO\tafter\n')
        self.assertEqual(unknown, ((0, header_start),))

    def test_unknown_region_between_markers_is_retained_when_closed(self):
        # Both markers are complete trusted events but an unknown region sits
        # between them: the disposition is interrupted, never closed.
        begin = b'ERROR\tBEGIN alpha\n'
        pre = b'WARN\tcut\n'
        fragment = b'  tail'
        end = b'INFO\tEND alpha\n'
        damage_start = len(begin) + len(pre) + len(fragment)
        damage_end = damage_start + 2
        blob = begin + pre + fragment + b'ZZ' + end
        damaged = ((damage_start, damage_end),)
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'e.bin')
            result = export_evidence(
                make_reader(blob)[0], target, size=len(blob),
                damaged=damaged, incident_ids=('alpha',), max_bytes=4096)
            self.assertEqual(result['status'], EVIDENCE_INCOMPLETE)
            self.assertEqual(result['incidents']['alpha'],
                             INCIDENT_INTERRUPTED)
            self.assertFalse(os.path.exists(target))
            # The unknown region spans the cut event's header through the
            # damage end; the END marker stays a trusted event.
            self.assertEqual(result['unknown'],
                             ((len(begin), damage_end),))

    def test_completed_disposition_survives_later_unknown(self):
        # A closed disposition stays closed even when damage later cuts an
        # unrelated tail event open.
        closed = b'ERROR\tBEGIN alpha\nINFO\tEND alpha\n'
        cut = b'WARN\tunrelated tail'
        damage = b'ZZ'
        blob = closed + cut + damage
        damaged = ((len(closed) + len(cut), len(blob)),)
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'e.bin')
            result = export_evidence(
                make_reader(blob)[0], target, size=len(blob),
                damaged=damaged, incident_ids=('alpha',), max_bytes=4096)
            self.assertEqual(result['status'], EVIDENCE_WRITTEN)
            self.assertEqual(result['incidents']['alpha'],
                             INCIDENT_CLOSED)
            self.assertEqual(result['unknown'],
                             ((len(closed), len(blob)),))

    def test_open_disposition_statuses(self):
        blob = b'ERROR\tBEGIN alpha\nINFO\tother\n'
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'e.bin')
            result = export_evidence(
                make_reader(blob)[0], target, size=len(blob), damaged=(),
                incident_ids=('alpha', 'gamma'), max_bytes=4096)
            self.assertEqual(result['incidents'],
                             {'alpha': INCIDENT_OPEN,
                              'gamma': INCIDENT_MISSING})
            self.assertEqual(result['status'], EVIDENCE_INCOMPLETE)

    def test_orphan_end_and_wrong_level_ignored(self):
        blob = (b'INFO\tEND alpha\n'
                b'WARN\tBEGIN alpha\n'
                b'ERROR\tBEGIN alpha extra\n'
                b'ERROR\tBEGIN alpha\n'
                b'INFO\tEND alpha\n')
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'e.bin')
            result = export_evidence(
                make_reader(blob)[0], target, size=len(blob), damaged=(),
                incident_ids=('alpha',), max_bytes=4096)
            # Only the ERROR header whose body is exactly 'BEGIN alpha' starts
            # a disposition; the INFO END then closes it. The WARN BEGIN, the
            # extra-text BEGIN and the leading orphan END are all ignored.
            self.assertEqual(result['incidents']['alpha'],
                             INCIDENT_CLOSED)
            begin_start = blob.index(b'ERROR\tBEGIN alpha\n',
                                     len(b'INFO\tEND alpha\n'))
            self.assertEqual(result['spans'],
                             ((begin_start, len(blob)),))

    def test_fresh_begin_replaces_completed_disposition(self):
        first = b'ERROR\tBEGIN alpha\nINFO\tEND alpha\n'
        second_open = b'ERROR\tBEGIN alpha\n'
        blob = first + second_open
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'e.bin')
            result = export_evidence(
                make_reader(blob)[0], target, size=len(blob), damaged=(),
                incident_ids=('alpha',), max_bytes=4096)
            self.assertEqual(result['incidents']['alpha'], INCIDENT_OPEN)
            self.assertFalse(os.path.exists(target))

    def test_adjacent_damaged_intervals_share_one_run_boundary(self):
        good = b'INFO\tone\nINFO\ttwo\n'
        blob = good + b'AB' + b'CD' + b'INFO\tafter\n'
        first = len(good)
        damaged = ((first, first + 2), (first + 2, first + 4))
        reader, stats = make_reader(blob)
        unknown = scan_coverage(reader, size=len(blob), damaged=damaged)
        # The damaged bytes end exactly at the next trusted header, so the
        # unknown region covers both adjacent intervals as one range.
        self.assertEqual(unknown, ((first, first + 4),))
        self.assertLessEqual(stats['peak'], 65536)

    def test_unknown_regions_separated_by_debris_stay_merged(self):
        # Two damaged intervals with only resync debris (no trusted header)
        # between them collapse into a single unknown region.
        good = b'INFO\tone\n'
        d1 = b'ZZ'
        debris = b'  debris line\n'
        d2 = b'QQ'
        after = b'INFO\tresumed\n'
        d1_start = len(good)
        d2_start = d1_start + len(d1) + len(debris)
        blob = good + d1 + debris + d2 + after
        damaged = ((d1_start, d1_start + len(d1)),
                   (d2_start, d2_start + len(d2)))
        unknown = scan_coverage(make_reader(blob)[0], size=len(blob),
                                damaged=damaged)
        self.assertEqual(unknown,
                         ((d1_start, d2_start + len(d2)),))

    def test_separate_unknown_regions_both_retained(self):
        begin = b'ERROR\tBEGIN alpha\n'
        cut1 = b'cut1'
        d1 = b'ZZ'
        middle = b'INFO\tmid\n'
        cut2 = b'cut2'
        d2 = b'YY'
        end = b'INFO\tEND alpha\n'
        d1_start = len(begin) + len(cut1)
        d2_start = d1_start + len(d1) + len(middle) + len(cut2)
        blob = begin + cut1 + d1 + middle + cut2 + d2 + end
        damaged = ((d1_start, d1_start + len(d1)),
                   (d2_start, d2_start + len(d2)))
        unknown = scan_coverage(make_reader(blob)[0], size=len(blob),
                                damaged=damaged)
        self.assertEqual(len(unknown), 2)
        # The first region begins with the cut 'cut1' fragment; the complete
        # BEGIN alpha header before it stays a trustworthy event.
        self.assertEqual(unknown[0][0], len(begin))
        with TemporaryDirectory() as tmp:
            result = export_evidence(
                make_reader(blob)[0], os.path.join(tmp, 'e'),
                size=len(blob), damaged=damaged,
                incident_ids=('alpha',), max_bytes=4096)
            # Two unknown regions sit between the trusted markers: the open
            # disposition is interrupted rather than paired.
            self.assertEqual(result['incidents']['alpha'],
                             INCIDENT_INTERRUPTED)
            self.assertEqual(len(result['unknown']), 2)

    def test_result_dict_keys_and_tuple_types(self):
        blob = b'ERROR\tBEGIN alpha\nINFO\tEND alpha\n'
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'e')
            result = export_evidence(
                make_reader(blob)[0], target, size=len(blob), damaged=(),
                incident_ids=('alpha',), max_bytes=4096)
            self.assertEqual(set(result),
                             {'status', 'incidents', 'unknown', 'spans',
                              'size'})
            self.assertIsInstance(result['spans'], tuple)
            self.assertIsInstance(result['unknown'], tuple)
            self.assertIsInstance(result['incidents'], dict)


class ContractTests(unittest.TestCase):
    def test_parameter_validation(self):
        blob = b'INFO\tx\n'
        good_kwargs = dict(size=len(blob), damaged=())
        with self.assertRaises(ValueError):
            scan_coverage('not callable', **good_kwargs)
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0], size=-1, damaged=())
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0],
                          size=64 * 1024 * 1024 + 1, damaged=())
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0], size=len(blob),
                          damaged=((0,),))
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0], size=len(blob),
                          damaged=((2, 1),))
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0], size=len(blob),
                          damaged=((0, len(blob) + 1),))
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0], size=len(blob),
                          damaged=((3, 4), (1, 2)))
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0], size=len(blob),
                          damaged=((1, 3), (2, 4)))
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'e')
            base = dict(size=len(blob), damaged=(), max_bytes=1024)
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=(), **base)
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=('a', 'a'), **base)
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=('bad id',), **base)
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=('x',), max_bytes=0,
                                size=len(blob), damaged=())
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=('x',),
                                max_bytes=1024 * 1024 + 1,
                                size=len(blob), damaged=())
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=(123,), **base)
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=('a', 'b', 'c', 'd', 'e'), **base)
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=('x' * 33,), **base)
            with self.assertRaises(ValueError):
                export_evidence(make_reader(blob)[0], target,
                                incident_ids=('bad/id',), **base)

    def test_empty_damaged_interval_rejected(self):
        blob = b'INFO\tx\n'
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0], size=len(blob),
                          damaged=((2, 2),))

    def test_damaged_interval_at_size_boundary_accepted(self):
        blob = b'INFO\tx\n'
        # An interval ending exactly at size is inside the source range. It
        # cuts the only line, so the whole unclosed event is unknown.
        unknown = scan_coverage(make_reader(blob)[0], size=len(blob),
                                damaged=((len(blob) - 1, len(blob)),))
        self.assertEqual(unknown, ((0, len(blob)),))

    def test_size_zero_snapshot_exports_incomplete_without_reads(self):
        reader, stats = make_reader(b'')
        with TemporaryDirectory() as tmp:
            result = export_evidence(
                reader, os.path.join(tmp, 'e'), size=0, damaged=(),
                incident_ids=('alpha',), max_bytes=4096)
        self.assertEqual(result['status'], EVIDENCE_INCOMPLETE)
        self.assertEqual(result['incidents'], {'alpha': INCIDENT_MISSING})
        self.assertEqual(stats['requests'], 0)

    def test_write_failure_keeps_destination_and_clears_temp(self):
        blob = b'ERROR\tBEGIN alpha\nINFO\tEND alpha\n'
        with TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'e')
            with open(target, 'wb') as handle:
                handle.write(b'keep me')
            # A directory standing in for the file makes os.replace fail after
            # staging succeeded.
            blocked = os.path.join(tmp, 'blocked')
            os.mkdir(blocked)
            with self.assertRaises(EvidenceError) as caught:
                export_evidence(
                    make_reader(blob)[0], blocked, size=len(blob),
                    damaged=(), incident_ids=('alpha',), max_bytes=4096)
            self.assertEqual(caught.exception.reason, WRITE_FAILED)
            with open(target, 'rb') as handle:
                self.assertEqual(handle.read(), b'keep me')
            self.assertEqual(sorted(os.listdir(tmp)), ['blocked', 'e'])

    def test_read_budget_never_exceeds_trusted_bytes(self):
        blob = b'ERROR\tBEGIN alpha\n' + b'INFO\tline\n' * 2000
        damaged = ((10, 14),)
        reader, stats = make_reader(blob)
        scan_coverage(reader, size=len(blob), damaged=damaged)
        trusted = len(blob) - 4
        self.assertLessEqual(stats['bytes'], trusted)

    def test_requests_never_exceed_64kib_even_for_large_runs(self):
        # Multi-line events stay inside the 16,384-byte event cap while the
        # source spans many 64 KiB read windows; total headers stay low.
        header = b'ERROR\tevent\n'
        continuation = b'  ' + b'x' * 200 + b'\n'
        unit = header + continuation * 70       # ~14 KiB per event
        blob = unit * 350
        self.assertGreater(len(blob), 4 * 1024 * 1024)
        reader, stats = make_reader(blob)
        scan_coverage(reader, size=len(blob), damaged=())
        self.assertLessEqual(stats['peak'], 65536)
        self.assertGreater(stats['requests'], 1)

    def test_too_many_damaged_intervals_rejected(self):
        blob = b'INFO\tx\n' * 300
        damaged = tuple((2 * i, 2 * i + 1) for i in range(257))
        with self.assertRaises(ValueError):
            scan_coverage(make_reader(blob)[0], size=len(blob),
                          damaged=damaged)

    def test_evidence_error_carries_reason_attribute(self):
        blob = b'  orphan\n'
        try:
            scan_coverage(make_reader(blob)[0], size=len(blob), damaged=())
        except EvidenceError as error:
            self.assertEqual(error.reason, INVALID_LOG)
        else:
            self.fail('EvidenceError was not raised')


if __name__ == '__main__':
    unittest.main(verbosity=2)
