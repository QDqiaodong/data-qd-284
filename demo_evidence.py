"""End-to-end forensics walkthrough with concise Chinese observations."""
import os
import resource
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tail import export_evidence, scan_coverage  # noqa: E402


def rss_kib():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def main():
    # 同一份日志的有损与无损对照。
    head = b'ERROR\tBEGIN alpha\n'
    middle = b'INFO\tmiddle event\n  continuation-'
    shadow = b'ERROR\tBEGIN shadow\n'
    tail = b'INFO\tEND alpha\n'
    damage_start = len(head) + len(middle)
    damaged = ((damage_start, damage_start + len(shadow)),)
    blob = head + middle + shadow + tail

    def read_at(offset, count):
        for start, end in damaged:
            assert not (offset < end and offset + count > start)
        return blob[offset:offset + count]

    print('== 覆盖检查（有损） ==')
    unknown = scan_coverage(read_at, size=len(blob), damaged=damaged)
    print('未知区:', tuple(unknown))

    with tempfile.TemporaryDirectory() as tmp:
        target = os.path.join(tmp, 'evidence.bin')

        print('== 事故证据导出（有损） ==')
        result = export_evidence(
            read_at, target, size=len(blob), damaged=damaged,
            incident_ids=('alpha', 'shadow'), max_bytes=4096)
        print('状态:', result['status'])
        print('处置:', result['incidents'])
        print('发布字节:', result['size'], '目标存在:', os.path.exists(target))

        print('== 同一快照无损对照 ==')
        clean = export_evidence(
            lambda o, c: blob[o:o + c], target, size=len(blob),
            damaged=(), incident_ids=('alpha',), max_bytes=4096)
        print('状态:', clean['status'], '处置:', clean['incidents'],
              '发布字节:', clean['size'])
        print('未知区:', clean['unknown'], '范围:', clean['spans'])

    # 约 48 MiB 大快照的资源观测。
    bulk_header = (b'ERROR\tbulk '
                   + b'h' * (2048 - len(b'ERROR\tbulk \n')) + b'\n')
    bulk_cont = b' ' + b'c' * (2048 - 2) + b'\n'
    bulk = (bulk_header + bulk_cont * 3) * (
        (48 * 1024 * 1024 - 32 * 1024) // 8192)
    prefix = b'ERROR\tBEGIN alpha\n'
    huge_end = b'INFO\tEND alpha\n'
    interrupted = b'ERROR\tBEGIN alpha\nINFO\tcut-'
    gap = b'Z' * 64
    narrow = (b'ERROR\tBEGIN alpha\nERROR\tBEGIN beta\n'
              b'WARN\twindow\n  frame\nINFO\tEND alpha\nINFO\tEND beta\n')
    big = prefix + bulk + huge_end + interrupted + gap + narrow
    ds = len(prefix) + len(bulk) + len(huge_end) + len(interrupted)
    big_damaged = ((ds, ds + len(gap)),)
    stats = {'requests': 0, 'bytes': 0, 'peak': 0}

    def big_read(offset, count):
        stats['requests'] += 1
        stats['bytes'] += count
        stats['peak'] = max(stats['peak'], count)
        return big[offset:offset + count]

    baseline = rss_kib()
    with tempfile.TemporaryDirectory() as tmp:
        big_result = export_evidence(
            big_read, os.path.join(tmp, 'big.bin'), size=len(big),
            damaged=big_damaged, incident_ids=('alpha', 'beta'),
            max_bytes=1 << 20)
    delta = rss_kib() - baseline
    print('== 48 MiB 快照资源观测 ==')
    print('源大小: %.1f MiB  状态: %s  发布字节: %d'
          % (len(big) / (1024 * 1024), big_result['status'],
             big_result['size']))
    print('读取请求: %d 次  累计字节: %d  单次峰值: %d 字节'
          % (stats['requests'], stats['bytes'], stats['peak']))
    print('进程峰值 RSS 增量: %d KiB (%.2f MiB)' % (delta, delta / 1024))


if __name__ == '__main__':
    main()
