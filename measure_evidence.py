"""Standalone resource measurement for the 48 MiB evidence scenario.

Run in a fresh interpreter so the peak RSS delta reflects only the export
work, not the unittest process's earlier allocations.
"""
import os
import resource
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tail import export_evidence, scan_coverage  # noqa: E402


def build_snapshot():
    bulk_header = (b'ERROR\tbulk '
                   + b'h' * (2048 - len(b'ERROR\tbulk \n')) + b'\n')
    bulk_cont = b' ' + b'c' * (2048 - 2) + b'\n'
    bulk_unit = bulk_header + bulk_cont * 3
    target_bulk = 48 * 1024 * 1024 - 32 * 1024
    bulk = bulk_unit * (target_bulk // len(bulk_unit))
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
    damage_start = (len(prefix) + len(bulk) + len(huge_end)
                    + len(interrupted_begin) + len(cut_line))
    return blob, ((damage_start, damage_start + len(damage)),)


def main():
    blob, damaged = build_snapshot()
    size = len(blob)
    trusted = size - sum(end - start for start, end in damaged)
    stats = {'requests': 0, 'bytes': 0, 'peak': 0}

    def read_at(offset, count):
        stats['requests'] += 1
        stats['bytes'] += count
        stats['peak'] = max(stats['peak'], count)
        return blob[offset:offset + count]

    baseline = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    target = os.path.join(os.getcwd(), '.measure-evidence.bin')
    result = export_evidence(
        read_at, target, size=size, damaged=damaged,
        incident_ids=('alpha', 'beta'), max_bytes=1024 * 1024)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    os.unlink(target)

    # A second, coverage-only call on the same snapshot shape.
    coverage = scan_coverage(read_at, size=size, damaged=damaged)

    print('source_bytes=%d (%d MiB)' % (size, size // (1024 * 1024)))
    print('trusted_bytes=%d damaged_bytes=%d'
          % (trusted, size - trusted))
    print('export status=%s published=%d spans=%s'
          % (result['status'], result['size'], result['spans']))
    print('unknown_ranges=%d first=%s'
          % (len(result['unknown']), result['unknown'][0]))
    print('read_requests=%d cumulative_bytes=%d max_request=%d'
          % (stats['requests'], stats['bytes'], stats['peak']))
    print('coverage unknown ranges=%d' % len(coverage))
    print('rss_baseline=%d KiB rss_peak=%d KiB delta=%d KiB (%.2f MiB)'
          % (baseline, peak, peak - baseline, (peak - baseline) / 1024))
    # Contract: scan <= S; export <= S + published (the second scan_coverage
    # call adds another S, so compare against 2*S + published overall).
    assert stats['bytes'] <= 2 * trusted + result['size'], stats['bytes']
    assert stats['peak'] <= 65536
    assert peak - baseline <= 16 * 1024, 'RSS delta exceeds 16 MiB'
    print('OK: read budget and 16 MiB RSS ceiling satisfied')


if __name__ == '__main__':
    main()
