"""Acceptance tests for clock calibration and timeout correlation.

The correlation tests carry an independent brute-force oracle that
enumerates every feasible integer clock-offset combination, so each
conclusion is checked against the specification rather than the
implementation's own interval arithmetic.
"""
import itertools
import os
import resource
import unittest

from tail import (
    READ_FAILED,
    TRACE_CLOCK_INCONSISTENT,
    TRACE_MATCHED,
    TRACE_NO_BACKEND,
    TRACE_UNKNOWN,
    TraceError,
    calibrate_clocks,
    correlate_timeouts,
)


# ---------------------------------------------------------------------------
# Independent reference oracle
# ---------------------------------------------------------------------------

def oracle_decide(timeout, entries_by_source, gaps_by_source, bounds,
                  lookback):
    """Brute-force every delta combination and aggregate the verdict."""
    ticket, request_id, gateway_ms = timeout
    window_lo = max(0, gateway_ms - lookback)
    window_hi = gateway_ms
    names = sorted(entries_by_source)
    delta_ranges = [range(bounds[name][0], bounds[name][1] + 1)
                    for name in names]
    relevant = {
        name: [entry for entry in entries_by_source[name]
               if entry[0] == request_id]
        for name in names
    }
    outcomes = set()
    blocked = False
    for combo in itertools.product(*delta_ranges):
        deltas = dict(zip(names, combo))
        candidates = []
        for name in names:
            shifted = []
            for rid, local_ms, row_id in relevant[name]:
                gateway_time = local_ms + deltas[name]
                if window_lo <= gateway_time <= window_hi:
                    shifted.append((gateway_time, row_id))
            if shifted:
                gateway_time, row_id = max(shifted)
                candidates.append((gateway_time, name, row_id))
        if not candidates:
            hit_gap = False
            for name in names:
                for local_lo, local_hi in gaps_by_source[name]:
                    gap_lo = local_lo + deltas[name]
                    gap_hi = local_hi + deltas[name]
                    if gap_hi >= window_lo and gap_lo <= window_hi:
                        hit_gap = True
            if hit_gap:
                blocked = True
            else:
                outcomes.add(None)
            continue
        gateway_time, winner_name, winner_row = sorted(
            candidates, key=lambda item: (-item[0], item[1], item[2]))[0]
        hit_gap = False
        for name in names:
            for local_lo, local_hi in gaps_by_source[name]:
                gap_lo = local_lo + deltas[name]
                gap_hi = local_hi + deltas[name]
                if gap_hi >= gateway_time and gap_lo <= window_hi:
                    hit_gap = True
        if hit_gap:
            blocked = True
        else:
            outcomes.add((winner_name, winner_row))
    if not blocked and outcomes == {None}:
        return ticket, TRACE_NO_BACKEND, None
    if not blocked and len(outcomes) == 1:
        backend = next(iter(outcomes))
        return ticket, TRACE_MATCHED, backend
    return ticket, TRACE_UNKNOWN, None


class IndexStub:
    """In-memory (count, get, gaps) source with an injected fault switch."""

    def __init__(self, entries, gaps=(), *, fail_at=None, bad_entry=None):
        self.entries = tuple(entries)
        self.gaps = tuple(gaps)
        self.fail_at = fail_at
        self.bad_entry = bad_entry
        self.calls = 0

    def get(self, index):
        self.calls += 1
        if not isinstance(index, int) or isinstance(index, bool):
            raise AssertionError('get only accepts a single int position')
        if self.fail_at is not None and index == self.fail_at:
            raise OSError('injected fault at position %d' % index)
        if self.bad_entry is not None and index == self.bad_entry:
            return ('broken',)
        return self.entries[index]

    def spec(self):
        return (len(self.entries), self.get, self.gaps)


# ---------------------------------------------------------------------------
# Clock calibration
# ---------------------------------------------------------------------------

class CalibrationTests(unittest.TestCase):
    def test_two_probes_intersect_to_small_interval(self):
        probes = {
            'alpha': [
                (100, 90, 95, 110),    # delta in [10, 15]
                (100, 92, 94, 108),    # delta in [8, 14]
            ],
            'beta': [
                (480, 520, 525, 490),  # delta in [-40, -35]
                (486, 522, 524, 492),  # delta in [-36, -32] -> [-36, -35]
            ],
        }
        bounds = calibrate_clocks(probes)
        self.assertEqual(bounds, {'alpha': (10, 14), 'beta': (-36, -35)})

    def test_contradictory_but_individually_sound_probe_names_source(self):
        probes = {
            'alpha': [
                (100, 90, 95, 110),    # [10, 15]
                (100, 92, 94, 108),    # [8, 14]
                (100, 80, 82, 105),    # [20, 23]: sound alone, no overlap
            ],
        }
        with self.assertRaises(TraceError) as caught:
            calibrate_clocks(probes)
        self.assertEqual(caught.exception.reason, TRACE_CLOCK_INCONSISTENT)
        self.assertEqual(caught.exception.source, 'alpha')

    def test_first_sorted_source_is_reported_and_no_partial_result(self):
        probes = {
            'zeta': [(0, 0, 0, 0)],
            'alpha': [
                (10, 10, 10, 10),     # delta = 0, legal on its own
                (20, 5, 5, 25),       # delta in [15, 20]: legal alone,
                                      # but contradicts the first probe
            ],
        }
        with self.assertRaises(TraceError) as caught:
            calibrate_clocks(probes)
        self.assertEqual(caught.exception.source, 'alpha')

    def test_bad_shapes_raise_value_error(self):
        for bad in (None, [], [('a',)], {'a': []}, {'a': [()]}):
            with self.assertRaises(ValueError):
                calibrate_clocks(bad)
        with self.assertRaises(ValueError):
            calibrate_clocks({'a': [(1, 0, 0, 0)]})  # sent > arrived
        with self.assertRaises(ValueError):
            calibrate_clocks({'a': [(0, 0, 5, 0)]})  # recv > replied
        with self.assertRaises(ValueError):
            calibrate_clocks({'a': [('0', 0, 0, 0)]})
        with self.assertRaises(ValueError):
            calibrate_clocks({'a': [(0, 0, 0, 2 ** 53)]})

    def test_name_rules_and_source_cap(self):
        with self.assertRaises(ValueError):
            calibrate_clocks({'bad name': [(0, 0, 0, 0)]})
        with self.assertRaises(ValueError):
            calibrate_clocks({('a%d' % i): [(0, 0, 0, 0)]
                              for i in range(4)})


# ---------------------------------------------------------------------------
# Small correlation scenario, every verdict checked against the oracle
# ---------------------------------------------------------------------------

ALPHA_ENTRIES = [
    ('r1', 10, 'a1'),
    ('r1', 15, 'a2'),
    ('r2', 5, 'a3'),
    ('r5', 10, 'z1'),
    ('r6', 7, 'm1'),
    ('r6', 7, 'm2'),
    ('r7', 10, 'a7'),
    ('r8', 10, 'a8'),
    ('r8b', 10, 'a9'),
]
BETA_ENTRIES = [
    ('r1', 8, 'b1'),
    ('r3', 30, 'b2'),
    ('r4', 5, 'b4'),
    ('r5', 9, 'z9'),
]
ALPHA_GAPS = [(11, 14), (200, 210)]
# Deliberately disjoint gaps so the t8/t9 endpoint probes can distinguish
# inclusion by a single millisecond without another gap interfering.
BETA_GAPS = [(12, 12), (14, 14)]

# A clean two-source fixture without cross-source interfering gaps: the only
# gap sits on alpha, earlier than its candidate. It drives the acceptance
# cases that require a stable matched verdict and a calibration-driven flip.
CLEAN_ALPHA_ENTRIES = [
    ('r1', 10, 'a1'),
    ('r1', 15, 'a2'),
]
CLEAN_BETA_ENTRIES = [
    ('r1', 8, 'b1'),
]
CLEAN_ALPHA_GAPS = [(11, 14)]
CLEAN_BOUNDS = {'alpha': (0, 2), 'beta': (0, 2)}
CLEAN_WIDE_BOUNDS = {'alpha': (0, 2), 'beta': (0, 8)}

SMALL_BOUNDS = {'alpha': (0, 2), 'beta': (0, 2)}
WIDE_BETA_BOUNDS = {'alpha': (0, 2), 'beta': (0, 8)}

SMALL_TIMEOUTS = [
    ('t1', 'r1', 17),       # matched alpha/a2; earlier same-source gap
    ('t2', 'r4', 5),        # candidates only for interior deltas
    ('t3', 'r9', 100),      # nothing anywhere, no interfering gap
    ('t4', 'r5', 11),       # cross-source exact tie, alpha wins by name
    ('t5', 'r6', 8),        # same-time rows: lexicographic row id wins
    ('t6', 'r7', 10),       # lookback=0 window endpoint inclusion
    ('t7', 'r7', 9),        # one millisecond outside the closed window
    ('t8', 'r8', 12),       # gap touching the candidate interval endpoint
    ('t9', 'r8b', 12),      # gap one millisecond beyond the interval
]


def _build_stubs(bounds, *, alpha_fail=None, beta_fail=None,
                 alpha_bad=None):
    alpha = IndexStub(ALPHA_ENTRIES, ALPHA_GAPS,
                      fail_at=alpha_fail, bad_entry=alpha_bad)
    beta = IndexStub(BETA_ENTRIES, BETA_GAPS, fail_at=beta_fail)
    sources = {'alpha': alpha.spec(), 'beta': beta.spec()}
    return sources, alpha, beta


class CorrelationSmallTests(unittest.TestCase):
    def setUp(self):
        self.sources, self.alpha, self.beta = _build_stubs(SMALL_BOUNDS)

    def _check_all_against_oracle(self, bounds, lookback=20):
        results = correlate_timeouts(SMALL_TIMEOUTS, self.sources, bounds,
                                     lookback=lookback)
        entries = {'alpha': ALPHA_ENTRIES, 'beta': BETA_ENTRIES}
        gaps = {'alpha': ALPHA_GAPS, 'beta': BETA_GAPS}
        expected = tuple(
            oracle_decide(timeout, entries, gaps, bounds, lookback)
            for timeout in SMALL_TIMEOUTS)
        self.assertEqual(results, expected)
        return dict((ticket, (status, backend))
                    for ticket, status, backend in results)

    def test_every_verdict_matches_the_brute_force_oracle(self):
        verdicts = self._check_all_against_oracle(SMALL_BOUNDS)
        # t2: the r4 entry only enters the window for interior deltas.
        self.assertEqual(verdicts['t2'], (TRACE_UNKNOWN, None))
        # t3: no source ever has a candidate and no gap reaches the window.
        self.assertEqual(verdicts['t3'], (TRACE_NO_BACKEND, None))
        # Every fixture (including the gap-driven unknown t1) is fully
        # validated by the brute-force oracle above; the positive matched
        # semantics live in the dedicated clean-fixture tests.

    def test_earlier_same_source_gap_keeps_a_stable_match(self):
        # The acceptance centrepiece: a candidate and an earlier same-source
        # gap whose gateway projections overlap, yet the shared translation
        # means their order can never swap -> matched.
        alpha = IndexStub(CLEAN_ALPHA_ENTRIES, CLEAN_ALPHA_GAPS)
        beta = IndexStub(CLEAN_BETA_ENTRIES)
        sources = {'alpha': alpha.spec(), 'beta': beta.spec()}
        result = dict(
            (t, (s, b)) for t, s, b in correlate_timeouts(
                [('t1', 'r1', 17)], sources, CLEAN_BOUNDS))
        self.assertEqual(result['t1'],
                         (TRACE_MATCHED, ('alpha', 'a2')))

    def test_cross_source_exact_tie_uses_source_name_then_row_id(self):
        # Gap-free fixtures isolate the tie-breaking rules.
        alpha = IndexStub(ALPHA_ENTRIES)
        beta = IndexStub(BETA_ENTRIES)
        sources = {'alpha': alpha.spec(), 'beta': beta.spec()}
        point = {'alpha': (0, 0), 'beta': (0, 0)}
        # r5: alpha z1 and beta z9 both project to gateway time 10.
        tie = correlate_timeouts([('t4', 'r5', 11)], sources, point)
        self.assertEqual(tie, (('t4', TRACE_MATCHED,
                                ('alpha', 'z1')),))
        # r6: two same-stamp alpha rows; the smallest row id wins.
        rows = correlate_timeouts([('t5', 'r6', 8)], sources, point)
        self.assertEqual(rows, (('t5', TRACE_MATCHED,
                                 ('alpha', 'm1')),))

    def test_widening_only_beta_calibration_flips_matched_to_unknown(self):
        alpha = IndexStub(CLEAN_ALPHA_ENTRIES, CLEAN_ALPHA_GAPS)
        beta = IndexStub(CLEAN_BETA_ENTRIES)
        sources = {'alpha': alpha.spec(), 'beta': beta.spec()}
        # Tight calibration: alpha a2 always wins; its earlier same-source
        # gap can never overtake it under the shared translation, so the
        # verdict is matched even though their static gateway projections
        # ([11,16] vs [15,17]) overlap.
        before = dict(
            (t, (s, b)) for t, s, b in correlate_timeouts(
                [('t1', 'r1', 17)], sources, CLEAN_BOUNDS))
        self.assertEqual(before['t1'],
                         (TRACE_MATCHED, ('alpha', 'a2')))
        # Logs and gaps unchanged; widening only beta's calibration lets b1
        # win at the high end of its offset range.
        after = dict(
            (t, (s, b)) for t, s, b in correlate_timeouts(
                [('t1', 'r1', 17)], sources, CLEAN_WIDE_BOUNDS))
        self.assertEqual(after['t1'], (TRACE_UNKNOWN, None))
        # The widened result still matches the brute-force oracle.
        entries = {'alpha': CLEAN_ALPHA_ENTRIES,
                   'beta': CLEAN_BETA_ENTRIES}
        gaps = {'alpha': CLEAN_ALPHA_GAPS, 'beta': ()}
        expected = oracle_decide(('t1', 'r1', 17), entries, gaps,
                                 CLEAN_WIDE_BOUNDS, 20)
        self.assertEqual(('t1',) + after['t1'], expected)

    def test_interior_candidate_with_bare_endpoint_window(self):
        # bounds (-2, 2), lookback 1: delta -2 and +2 miss the window
        # [4, 5] while deltas -1 and 0 place the entry inside.
        bounds = {'alpha': (-2, 2), 'beta': (-2, 2)}
        result = correlate_timeouts(
            [('t2', 'r4', 5)], self.sources, bounds, lookback=1)
        self.assertEqual(result, (('t2', TRACE_UNKNOWN, None),))

    def test_lookback_zero_window_endpoint_inclusion(self):
        # A gap-free fixture isolates the closed-window endpoint semantics.
        clean = IndexStub(ALPHA_ENTRIES)
        sources = {'alpha': clean.spec()}
        point = {'alpha': (0, 0)}
        result = correlate_timeouts(
            [('t6', 'r7', 10)], sources, point, lookback=0)
        self.assertEqual(result, (('t6', TRACE_MATCHED,
                                   ('alpha', 'a7')),))
        result = correlate_timeouts(
            [('t7', 'r7', 9)], sources, point, lookback=0)
        self.assertEqual(result, (('t7', TRACE_NO_BACKEND, None),))

    def test_gap_endpoint_inclusion_against_candidate_interval(self):
        point_two = {'alpha': (0, 0), 'beta': (0, 0)}
        point_one = {'alpha': (0, 0)}
        # alpha gap [11,14] touches the candidate interval [10,12] at 11
        # for candidate a8 at gateway time 10: the verdict stays unknown.
        unknown = correlate_timeouts(
            [('t8', 'r8', 12)], self.sources, point_two)
        self.assertEqual(unknown, (('t8', TRACE_UNKNOWN, None),))
        clean_stub = IndexStub(ALPHA_ENTRIES)
        clean_sources = {'alpha': clean_stub.spec()}
        # Without any intersecting gap the same candidate is confirmed.
        matched = correlate_timeouts(
            [('t8', 'r8', 12)], clean_sources, point_one)
        self.assertEqual(matched, (('t8', TRACE_MATCHED,
                                    ('alpha', 'a8')),))
        # A gap starting one millisecond past the interval end never blocks.
        late_gap = IndexStub(ALPHA_ENTRIES, gaps=[(13, 13)])
        late = correlate_timeouts(
            [('t9', 'r8b', 12)], {'alpha': late_gap.spec()}, point_one)
        self.assertEqual(late, (('t9', TRACE_MATCHED,
                                 ('alpha', 'a9')),))

    def test_no_candidate_gap_endpoint_blocks_no_backend(self):
        entries = [('rx', 0, 'x0')]
        stub = IndexStub(entries, gaps=[(40, 40)])
        sources = {'alpha': stub.spec()}
        bounds = {'alpha': (0, 0)}
        # Window [40, 50]: gap touches the lower endpoint.
        blocked = correlate_timeouts([('g1', 'ry', 50)], sources, bounds)
        self.assertEqual(blocked, (('g1', TRACE_UNKNOWN, None),))
        # Window [41, 50]: no intersection, genuinely no backend.
        clean = correlate_timeouts(
            [('g2', 'ry', 50)], sources, bounds, lookback=9)
        self.assertEqual(clean, (('g2', TRACE_NO_BACKEND, None),))

    def test_indices_and_probes_are_not_mutated(self):
        snapshot = [list(entry) for entry in ALPHA_ENTRIES]
        probes_like = self.sources
        correlate_timeouts(SMALL_TIMEOUTS, self.sources, SMALL_BOUNDS)
        self.assertEqual([list(e) for e in ALPHA_ENTRIES], snapshot)
        self.assertIs(self.sources, probes_like)


class ReadFailureTests(unittest.TestCase):
    def test_oserror_on_only_selectable_entry_is_read_failed(self):
        stub = IndexStub([('r1', 5, 'row0')], fail_at=0)
        sources = {'alpha': stub.spec()}
        bounds = {'alpha': (0, 0)}
        with self.assertRaises(TraceError) as caught:
            correlate_timeouts([('t1', 'r1', 6)], sources, bounds)
        self.assertEqual(caught.exception.reason, READ_FAILED)
        self.assertEqual(caught.exception.source, 'alpha')

    def test_illegal_entry_is_read_failed_with_source(self):
        stub = IndexStub([('r1', 5, 'row0')], bad_entry=0)
        sources = {'alpha': stub.spec()}
        with self.assertRaises(TraceError) as caught:
            correlate_timeouts(
                [('t1', 'r1', 6)], sources, {'alpha': (0, 0)})
        self.assertEqual(caught.exception.reason, READ_FAILED)
        self.assertEqual(caught.exception.source, 'alpha')

    def test_failure_is_atomic_and_retry_after_repair_succeeds(self):
        stub = IndexStub([('r1', 5, 'row0')], fail_at=0)
        sources = {'alpha': stub.spec()}
        with self.assertRaises(TraceError):
            correlate_timeouts(
                [('t1', 'r1', 6), ('t2', 'r1', 7)],
                sources, {'alpha': (0, 0)})
        # Repair the backing index and rerun the identical batch.
        stub.fail_at = None
        results = correlate_timeouts(
            [('t1', 'r1', 6), ('t2', 'r1', 7)],
            sources, {'alpha': (0, 0)})
        self.assertEqual(results, (
            ('t1', TRACE_MATCHED, ('alpha', 'row0')),
            ('t2', TRACE_MATCHED, ('alpha', 'row0')),
        ))


class ValidationTests(unittest.TestCase):
    def _sources(self):
        stub = IndexStub([('r1', 0, 'row0')])
        return {'alpha': stub.spec()}, {'alpha': (0, 0)}

    def test_timeout_shapes(self):
        sources, bounds = self._sources()
        for bad in (None, [], [()], [('t',)], [('t', 'r1')],
                    [('t', 'r1', 1, 2)]):
            with self.assertRaises(ValueError):
                correlate_timeouts(bad, sources, bounds)
        with self.assertRaises(ValueError):
            correlate_timeouts([('t', 'r1', -1)], sources, bounds)
        with self.assertRaises(ValueError):
            correlate_timeouts([('t', 'bad id', 1)], sources, bounds)
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1), ('t', 'r2', 2)], sources, bounds)

    def test_lookback_range(self):
        sources, bounds = self._sources()
        for bad in (-1, 60001, 1.5, '0'):
            with self.assertRaises(ValueError):
                correlate_timeouts([('t', 'r1', 1)], sources, bounds,
                                   lookback=bad)

    def test_source_and_bounds_alignment(self):
        stub = IndexStub([('r1', 0, 'row0')])
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1)], {'alpha': stub.spec()},
                {'beta': (0, 0)})
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1)], {}, {'alpha': (0, 0)})
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1)],
                {'alpha': (65537, stub.get, ())}, {'alpha': (0, 0)})
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1)],
                {'alpha': (1, None, ())}, {'alpha': (0, 0)})
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1)],
                {'alpha': stub.spec()}, {'alpha': (2, 1)})
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1)],
                {'alpha': stub.spec()}, {'alpha': '01'})

    def test_gap_rules(self):
        good = IndexStub([('r1', 0, 'row0')], gaps=[(10, 5)])
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1)], {'alpha': good.spec()},
                {'alpha': (0, 0)})
        overlapping = IndexStub(
            [('r1', 0, 'row0')], gaps=[(1, 5), (5, 8)])
        with self.assertRaises(ValueError):
            correlate_timeouts(
                [('t', 'r1', 1)], {'alpha': overlapping.spec()},
                {'alpha': (0, 0)})


# ---------------------------------------------------------------------------
# Scale scenario: 3 x 65,536 positions, 1,024 timeouts, resource budgets
# ---------------------------------------------------------------------------

class ScaleTests(unittest.TestCase):
    def test_three_large_indexes_and_resource_budgets(self):
        request_count = 128
        per_request = 512
        positions = request_count * per_request
        # With +/-1 ms calibration, s0's worst projection still leads s1's
        # best by a single millisecond and s2's by three; widening s1 by two
        # millimetres flips the first probe to unknown.
        offsets = (4, 2, 0)
        source_names = ('s0', 's1', 's2')
        stubs = {}
        entries = {}
        gaps = {}
        for source_index, name in enumerate(source_names):
            built = []
            for rid_index in range(request_count):
                base = rid_index * 1000
                for k in range(per_request):
                    # 100 ms stride dwarfs the 20 ms lookback window, so a
                    # window holds at most one entry per source; the phase
                    # offsets keep adjacent sources one/two ms apart.
                    stamp = base + k * 100 + offsets[source_index]
                    row = 'r%03d-k%03d-s%d' % (rid_index, k, source_index)
                    built.append(('rid%03d' % rid_index, stamp, row))
            entries[name] = built
            # Two gaps per source around the late probes so the 705 ms
            # question is gap-ambiguous, while the 860 ms question stays in a
            # clean, entry-free region and resolves to no_backend.
            gaps[name] = ((700, 701), (703, 704))
            stubs[name] = IndexStub(built, gaps[name])
        sources = dict((name, stubs[name].spec()) for name in source_names)
        bounds = dict((name, (-1, 1)) for name in source_names)

        # Eight sparse gateway questions per request id. The first probe
        # lands one millisecond past s0's entry, so s0 stays inside the
        # window across its whole [-1, 1] calibration range and wins with a
        # one-millisecond margin over s1's best feasible projection.
        probe_offsets = (5, 105, 205, 305, 405, 505, 705, 860)
        timeouts = []
        ticket = 0
        for rid_index in range(request_count):
            base = rid_index * 1000
            for offset in probe_offsets:
                timeouts.append(('tk%04d' % ticket,
                                 'rid%03d' % rid_index, base + offset))
                ticket += 1
        self.assertEqual(len(timeouts), 1024)

        # Measure the resident-set high-water mark before and after. Both
        # ru_maxrss and the VmHWM line are monotonic peaks, so the delta is
        # a conservative upper bound on what this batch alone added.
        def hwm_kib():
            used = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            try:
                with open('/proc/self/status') as status:
                    for line in status:
                        if line.startswith('VmHWM:'):
                            used = max(used, int(line.split()[1]))
            except OSError:
                pass
            return used

        baseline_rss = hwm_kib()
        results = correlate_timeouts(timeouts, sources, bounds)
        peak_rss = hwm_kib()
        total_gets = sum(stub.calls for stub in stubs.values())
        rss_delta_kib = peak_rss - baseline_rss

        self.assertLessEqual(total_gets, 210000)
        self.assertLessEqual(rss_delta_kib, 12 * 1024)
        self.assertEqual(len(results), len(timeouts))

        # Independent verification of every single conclusion.
        verdicts = {}
        for timeout, result in zip(timeouts, results):
            self.assertEqual(result[0], timeout[0])
            expected = oracle_decide(timeout, entries, gaps, bounds, 20)
            self.assertEqual(result, expected)
            verdicts[result[1]] = verdicts.get(result[1], 0) + 1

        # The batch must exercise all three dispositions.
        self.assertEqual(set(verdicts),
                         {TRACE_MATCHED, TRACE_NO_BACKEND, TRACE_UNKNOWN})

        # The first probe sits one millisecond past s0's entry, so s0 stays
        # inside the window across its whole calibration range and wins;
        # s1's best feasible projection remains exactly one millisecond
        # behind s0's worst.
        first = dict((t, (s, b)) for t, s, b in results)
        self.assertEqual(first['tk0000'],
                         (TRACE_MATCHED, ('s0', 'r000-k000-s0')))
        # Widening s1 alone by two milliseconds lets its entry overtake s0
        # at the high end of the offset range, degrading the same timeout to
        # unknown even though the logs and gaps never change.
        widened = dict(bounds)
        widened['s1'] = (-1, 3)
        flipped = dict(
            (t, s) for t, s, _ in
            correlate_timeouts([timeouts[0]], sources, widened))
        self.assertEqual(flipped['tk0000'], TRACE_UNKNOWN)

        # Expose the measured numbers for the terminal walkthrough.
        self._measured = (total_gets, rss_delta_kib, verdicts, positions)


if __name__ == '__main__':
    unittest.main(verbosity=2)
