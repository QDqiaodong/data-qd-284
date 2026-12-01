"""网关超时定位演示：时钟校准、告警结论翻转与规模资源观测（中文）。

运行：python3 -I demo_trace.py
仅使用标准库，所有后端索引都是进程内的本地替身。
"""
import os
import resource
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tail import (  # noqa: E402
    TRACE_MATCHED,
    TRACE_NO_BACKEND,
    TRACE_UNKNOWN,
    TraceError,
    calibrate_clocks,
    correlate_timeouts,
)


class MemoryIndex:
    """只按位置给记录的本地索引替身，顺带统计 get 次数。"""

    def __init__(self, entries, gaps=()):
        self._entries = tuple(entries)
        self.gaps = tuple(gaps)
        self.calls = 0

    def get(self, index):
        self.calls += 1
        return self._entries[index]

    def spec(self):
        return (len(self._entries), self.get, self.gaps)


def show_calibration():
    print('== 一、时钟校准 ==')
    # 后端 alpha 的真实偏差是 +12ms：本地时间加 12 得到网关时间。
    probes = {
        'alpha': [
            # sent, received_local, replied_local, arrived
            (100, 90, 95, 110),    # 约束 delta ∈ [10, 15]
            (100, 92, 94, 108),    # 约束 delta ∈ [8, 14]
        ],
        'beta': [
            (480, 520, 525, 490),  # 约束 delta ∈ [-40, -35]
            (486, 522, 524, 492),  # 约束 delta ∈ [-36, -32]
        ],
    }
    bounds = calibrate_clocks(probes)
    print('alpha 探针允许的偏差区间: %r（真实偏差 +12 落在此处）'
          % (bounds['alpha'],))
    print('beta  探针允许的偏差区间: %r（真实偏差约 -35）'
          % (bounds['beta'],))

    # 第三条探针单独合法，却与前两条无法共用一个偏差。
    contradictory = dict(probes)
    contradictory['alpha'] = probes['alpha'] + [
        (100, 80, 82, 105),       # 单独成立：delta ∈ [20, 23]
    ]
    try:
        calibrate_clocks(contradictory)
    except TraceError as error:
        print('加入矛盾探针后: reason=%s source=%s（不返回部分结果）'
              % (error.reason, error.source))
    print()


def show_correlation_flip():
    print('== 二、校准变化前后的告警结论 ==')
    alpha = MemoryIndex(
        [('r1', 10, 'a1'), ('r1', 15, 'a2')],
        gaps=[(11, 14)],
    )
    beta = MemoryIndex([('r1', 8, 'b1')])
    sources = {'alpha': alpha.spec(), 'beta': beta.spec()}

    tight = {'alpha': (0, 2), 'beta': (0, 2)}
    before = correlate_timeouts([('t1', 'r1', 17)], sources, tight)[0]
    print('窄校准 %s:' % tight)
    print('  -> status=%s backend=%s' % (before[1], before[2]))
    print('     alpha 的缺口 [11,14] 投影到网关轴与候选时间范围 [15,17] '
          '静态重叠，')
    print('     但缺口在候选之前，整体平移下顺序永不交换，因此可确认。')

    # 只放宽 beta 的校准，日志与缺口完全不动。
    wide = {'alpha': (0, 2), 'beta': (0, 8)}
    after = correlate_timeouts([('t1', 'r1', 17)], sources, wide)[0]
    print('仅放宽 beta 校准 %s:' % wide)
    print('  -> status=%s backend=%s（beta 在大偏差下反超，结论降级）'
          % (after[1], after[2]))

    # 无后端与缺口不可判定的对照。
    clean = MemoryIndex([('r9', 5, 'x0')])
    no_backend = correlate_timeouts(
        [('t2', 'r9', 100)], {'solo': clean.spec()},
        {'solo': (0, 0)})[0]
    gappy = MemoryIndex([('r9', 5, 'x0')], gaps=[(95, 100)])
    unknown = correlate_timeouts(
        [('t3', 'r9', 100)], {'solo': gappy.spec()},
        {'solo': (0, 0)})[0]
    print('干净窗口: status=%s（确实没有处理）' % no_backend[1])
    print('缺口与窗口相交: status=%s（现有观测无法判定）' % unknown[1])
    print()


def show_scale_run():
    print('== 三、规模场景资源观测 ==')
    request_count, per_request = 128, 512
    positions = request_count * per_request
    offsets = (4, 2, 0)
    names = ('s0', 's1', 's2')
    stubs, sources = {}, {}
    for source_index, name in enumerate(names):
        built = []
        for rid_index in range(request_count):
            base = rid_index * 1000
            for k in range(per_request):
                stamp = base + k * 100 + offsets[source_index]
                row = 'r%03d-k%03d-s%d' % (rid_index, k, source_index)
                built.append(('rid%03d' % rid_index, stamp, row))
        stubs[name] = MemoryIndex(built, gaps=((700, 701), (703, 704)))
        sources[name] = stubs[name].spec()
    bounds = dict((name, (-1, 1)) for name in names)

    probe_offsets = (5, 105, 205, 305, 405, 505, 705, 860)
    timeouts = []
    ticket = 0
    for rid_index in range(request_count):
        base = rid_index * 1000
        for offset in probe_offsets:
            timeouts.append(('tk%04d' % ticket,
                             'rid%03d' % rid_index, base + offset))
            ticket += 1

    baseline = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    started = time.time()
    results = correlate_timeouts(timeouts, sources, bounds)
    elapsed = time.time() - started
    rss_delta = resource.getrusage(
        resource.RUSAGE_SELF).ru_maxrss - baseline
    total_gets = sum(stub.calls for stub in stubs.values())
    counts = {TRACE_MATCHED: 0, TRACE_NO_BACKEND: 0, TRACE_UNKNOWN: 0}
    for _, status, _ in results:
        counts[status] += 1

    print('来源数 3，每来源位置 %d；超时 %d 条' % (positions, len(timeouts)))
    print('实际 get 合计: %d 次（预算 210000）' % total_gets)
    print('进程峰值 RSS 增量: %d KiB（预算 12288 KiB）' % rss_delta)
    print('结论分布: matched=%d no_backend=%d unknown=%d，耗时 %.2fs'
          % (counts[TRACE_MATCHED], counts[TRACE_NO_BACKEND],
             counts[TRACE_UNKNOWN], elapsed))
    first = results[0]
    print('首条（比另一来源仅快 1ms 的边界条目）: status=%s backend=%s'
          % (first[1], first[2]))


def main():
    show_calibration()
    show_correlation_flip()
    show_scale_run()


if __name__ == '__main__':
    main()
