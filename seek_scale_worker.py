"""32 MiB 验收规模场景：构建可范围读取归档并抽样限额读取（中文观测）。

用法：python3 -I seek_scale_worker.py [工作目录]
不传目录时自建临时目录。进程内先流式生成 32 MiB 源文件，再以文件回调构建，
因此 RSS 增量只覆盖构建与抽样读取。末尾打印中文观测行和可被测试解析的
``METRIC key=value`` 行；任何预算不符都会以非零状态退出。
"""
import json
import os
import resource
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from seek_support import close_file_reader, file_range_reader  # noqa: E402
from tail import (  # noqa: E402
    SEEK_OK,
    build_seek_archive,
    read_seek_events,
)

KIB = 1024
MIB = 1024 * KIB

GROUPS = 1024
EVENTS_PER_GROUP = 4
LINE_BYTES = 2048                 # 四行均为 2,048 字节（含换行）
SOURCE_SIZE = GROUPS * EVENTS_PER_GROUP * 4 * LINE_BYTES  # 32 MiB

# 分散在 1,024 组中的 12 个抽样序号，各自属于不同组，块依赖互不重叠。
SAMPLE_ORDINALS = (
    0, 549, 1026, 1247, 2012, 2489,
    2802, 3247, 3552, 3721, 3894, 3999,
)


def hwm_kib():
    used = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    try:
        with open('/proc/self/status', encoding='ascii') as status:
            for line in status:
                if line.startswith('VmHWM:'):
                    used = max(used, int(line.split()[1]))
    except OSError:
        pass
    return used


class _XorShift:
    """固定种子 xorshift32，产出确定性伪随机可打印 ASCII 字节。"""

    __slots__ = ('state',)

    def __init__(self, seed):
        self.state = seed & 0xFFFFFFFF or 1

    def printable_line_fill(self, length):
        out = bytearray(length)
        state = self.state
        for i in range(length):
            state ^= (state << 13) & 0xFFFFFFFF
            state ^= state >> 17
            state ^= (state << 5) & 0xFFFFFFFF
            state &= 0xFFFFFFFF
            out[i] = 32 + (state % 95)      # 32..126：可打印 ASCII，无换行/制表
        self.state = state
        return bytes(out)


def _line(prefix, fill):
    """把前缀与随机填充补成恰好 LINE_BYTES（含末尾换行）的物理行。"""
    assert len(prefix) + len(fill) + 1 == LINE_BYTES
    return prefix + fill + b'\n'


def generate_source(path):
    """流式写出验收规定的 32 MiB 日志，返回字节数。"""
    rng = _XorShift(0x5EED_1234)
    with open(path, 'wb') as handle:
        for group in range(GROUPS):
            # 每组同一份三行堆栈：生成一次，四条事件逐字节复用。
            stack = []
            for frame in range(3):
                prefix = ('  stack g%04d frame %d ' % (group, frame)).encode('ascii')
                fill = rng.printable_line_fill(LINE_BYTES - 1 - len(prefix))
                stack.append(_line(prefix, fill))
            stack_blob = b''.join(stack)
            for event in range(EVENTS_PER_GROUP):
                ordinal = group * EVENTS_PER_GROUP + event
                level = ('INFO', 'WARN', 'ERROR', 'INFO')[event]
                prefix = ('%s\tg%04d-e%d ordinal=%05d '
                          % (level, group, event, ordinal)).encode('ascii')
                fill = rng.printable_line_fill(LINE_BYTES - 1 - len(prefix))
                handle.write(_line(prefix, fill))
                handle.write(stack_blob)
    return os.path.getsize(path)


def main(argv):
    workdir = argv[1] if len(argv) > 1 else tempfile.mkdtemp(
        prefix='seek-scale-')
    os.makedirs(workdir, exist_ok=True)
    source_path = os.path.join(workdir, 'source-32m.log')
    body_path = os.path.join(workdir, 'seek-archive.body')
    manifest_path = os.path.join(workdir, 'seek-manifest.json')

    generated = generate_source(source_path)
    assert generated == SOURCE_SIZE, (generated, SOURCE_SIZE)

    baseline_rss = hwm_kib()

    source_read, source_stats = file_range_reader(source_path)
    manifest = build_seek_archive(source_read, body_path, size=SOURCE_SIZE)
    close_file_reader(source_read)
    build_rss = hwm_kib()
    rss_delta_kib = build_rss - baseline_rss

    manifest_bytes = len(json.dumps(
        manifest, separators=(',', ':')).encode('utf-8'))
    archive_bytes = os.path.getsize(body_path)
    total_bytes = archive_bytes + manifest_bytes
    ratio = total_bytes / SOURCE_SIZE

    # 清单落盘再重载，演示“清单重开”并使用 JSON 往返后的清单读取。
    with open(manifest_path, 'w', encoding='utf-8') as handle:
        json.dump(manifest, handle, separators=(',', ':'))
    with open(manifest_path, 'r', encoding='utf-8') as handle:
        reopened = json.load(handle)

    # 抽样：额度恰好等于抽样事件所需整块的并集，不请求任何未选中块。
    blocks = reopened['blocks']
    events = reopened['events']
    needed_block_ids = set()
    expected_ranges = []
    for ordinal in SAMPLE_ORDINALS:
        for block_id in events[ordinal]['blocks']:
            if block_id not in needed_block_ids:
                needed_block_ids.add(block_id)
                record = blocks[block_id]
                expected_ranges.append((record['offset'], record['size']))
    quota = sum(blocks[bid]['size'] for bid in needed_block_ids)
    expected_ranges.sort()

    remote_read, remote_stats = file_range_reader(body_path)
    # 记录精确范围：包一层日志。
    requested_ranges = []

    def logged_remote(offset, count):
        requested_ranges.append((offset, count))
        return remote_read(offset, count)

    results = read_seek_events(reopened, logged_remote,
                               SAMPLE_ORDINALS, max_bytes=quota)
    close_file_reader(remote_read)

    # 逐字节核对抽样原文（直接读源文件对应 start/end）。
    src_fd = os.open(source_path, os.O_RDONLY)
    try:
        for (ordinal, status, data), sample in zip(results, SAMPLE_ORDINALS):
            assert ordinal == sample
            assert status == SEEK_OK, (ordinal, status)
            record = events[ordinal]
            expected = os.pread(src_fd, record['end'] - record['start'],
                                record['start'])
            assert data == expected, 'sample %d mismatch' % ordinal
    finally:
        os.close(src_fd)

    assert requested_ranges == expected_ranges, (
        'requested ranges differ from selected blocks')
    assert remote_stats['requests'] == len(needed_block_ids)
    assert remote_stats['bytes'] == quota
    assert source_stats['bytes'] == SOURCE_SIZE
    assert source_stats['peak'] <= 65536
    assert ratio <= 0.52, ratio
    assert rss_delta_kib <= 24 * KIB, rss_delta_kib

    print('== 32 MiB 规模场景（1024 组 × 4 条 × 8 KiB）==')
    print('源文件: %d 字节 (%.1f MiB)' % (SOURCE_SIZE, SOURCE_SIZE / MIB))
    print('构建源读取: %d 次请求 / 累计 %d 字节 / 单请求峰值 %d 字节'
          % (source_stats['requests'], source_stats['bytes'],
             source_stats['peak']))
    print('归档正文: %d 字节 (%.2f MiB)；清单紧凑 JSON: %d 字节 (%.2f KiB)'
          % (archive_bytes, archive_bytes / MIB, manifest_bytes,
             manifest_bytes / KIB))
    print('合计/原日志 = %.4f（上限 0.52）；块数=%d 事件数=%d'
          % (ratio, len(blocks), len(events)))
    print('构建峰值 RSS 增量: %d KiB (%.2f MiB，上限 24 MiB)'
          % (rss_delta_kib, rss_delta_kib / KIB))
    print('抽样 %d 条: 序号 %s' % (len(SAMPLE_ORDINALS), SAMPLE_ORDINALS))
    print('抽样远端请求: %d 个整块 / 合计 %d 字节 (%.1f KiB)，范围与清单完全一致'
          % (len(requested_ranges), remote_stats['bytes'],
             remote_stats['bytes'] / KIB))
    for ordinal, status, _data in results:
        print('  事件 %4d -> %s（%d 字节）'
              % (ordinal, status, len(_data)))
    print('METRIC source_size=%d' % SOURCE_SIZE)
    print('METRIC source_requests=%d source_read_bytes=%d max_request=%d'
          % (source_stats['requests'], source_stats['bytes'],
             source_stats['peak']))
    print('METRIC archive_bytes=%d manifest_bytes=%d total_ratio=%.6f'
          % (archive_bytes, manifest_bytes, ratio))
    print('METRIC rss_delta_kib=%d' % rss_delta_kib)
    print('METRIC events=%d blocks=%d sampled=%d sample_requests=%d '
          'sample_bytes=%d quota=%d'
          % (len(events), len(blocks), len(SAMPLE_ORDINALS),
             len(requested_ranges), remote_stats['bytes'], quota))
    print('METRIC scale_ok=1')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
