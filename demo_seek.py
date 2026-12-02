"""封存日志的可范围归档走查（中文）：额度边界、坏块/短读/OSError 与 32 MiB 规模。

运行：python3 -I demo_seek.py
仅使用标准库。小规模场景在进程内完成；32 MiB 规模场景由
seek_scale_worker.py 子进程独立测量 RSS。
"""
import json
import os
import subprocess
import sys
import tempfile
import random

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from seek_support import (  # noqa: E402
    BOUNDARY_QUOTA,
    BOUNDARY_ORDINALS,
    SINGLE_ORDINAL,
    FaultRemote,
    build_small_fixture,
    make_source_reader,
)
from tail import (  # noqa: E402
    INVALID_LOG,
    READ_FAILED,
    SEEK_OK,
    SEEK_OVER_BUDGET,
    SEEK_UNAVAILABLE,
    SeekArchiveError,
    build_seek_archive,
    read_seek_events,
)

PROJECT = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(PROJECT, 'seek_scale_worker.py')

STATUS_CN = {
    SEEK_OK: '成功 ok',
    SEEK_OVER_BUDGET: '超额 over_budget（不占额度、不请求）',
    SEEK_UNAVAILABLE: '不可用 unavailable（块校验/读取失败）',
}


def role_label(roles, ordinal):
    role = roles[ordinal]
    if role[0] == 'group':
        return '第%d组第%d条' % (role[1] + 1, role[2] + 1)
    if role[0] == 'dup':
        return '与序号%d逐字节相同的重复事件' % role[1]
    if role[0] == 'multi':
        return '含多字节字符的事件'
    return '单行头小事件'


def print_requests(remote, manifest, *, indent='    '):
    if not remote.calls:
        print(indent + '（没有任何远端范围请求）')
        return
    total = 0
    for offset, count in remote.calls:
        bid = remote.block_id_for(offset, count)
        total += count
        digest = manifest['blocks'][bid]['sha256'][:12] if bid is not None else '?'
        print('%s远端请求 block#%-2s offset=%-6d size=%-5d sha=%s…'
              % (indent, bid, offset, count, digest))
    print('%s实际请求 %d 个整块，合计 %d 字节'
          % (indent, len(remote.calls), total))


def run_batch(title, manifest, remote, ordinals, quota, roles,
              event_blobs, *, verify=True):
    print('--- %s ---' % title)
    print('  查询序号（优先次序）: %s；max_bytes=%d' % (ordinals, quota))
    results = read_seek_events(manifest, remote.read_at, ordinals,
                               max_bytes=quota)
    for ordinal, status, data in results:
        label = role_label(roles, ordinal)
        extra = ('%d 字节，与原文一致' % len(data)) if status == SEEK_OK else 'data=None'
        if verify and status == SEEK_OK:
            assert data == event_blobs[ordinal], ordinal
        print('  事件 %2d %-28s -> %-46s %s'
              % (ordinal, label, STATUS_CN[status], extra))
    print_requests(remote, manifest)
    return results


def main():
    print('=' * 78)
    print('一、构建可按字节范围读取的去重归档（3 组 × 4 条共享堆栈，'
          '另加逐字节重复事件、多字节事件与单行事件）')
    print('=' * 78)
    blob, event_blobs, roles = build_small_fixture()
    source_reader, source_stats = make_source_reader(blob)
    with tempfile.TemporaryDirectory(prefix='seek-demo-') as tmp:
        body_path = os.path.join(tmp, 'seek-archive.body')
        manifest = build_seek_archive(source_reader, body_path,
                                     size=len(blob))
        body = open(body_path, 'rb').read()
        # 清单经标准库 JSON 保存/重载后再使用。
        manifest_json = json.dumps(manifest, separators=(',', ':'))
        with open(os.path.join(tmp, 'manifest.json'), 'w',
                  encoding='utf-8') as handle:
            handle.write(manifest_json)
        with open(os.path.join(tmp, 'manifest.json'), 'r',
                 encoding='utf-8') as handle:
            manifest = json.load(handle)

        print('源日志 %d 字节；构建源回调 %d 次请求、累计 %d 字节（<= size）'
              % (len(blob), source_stats['requests'], source_stats['bytes']))
        print('归档正文 %d 字节；清单紧凑 JSON %d 字节；块数 %d；事件数 %d'
              % (len(body), len(manifest_json.encode('utf-8')),
                 len(manifest['blocks']), len(manifest['events'])))
        # 独立核对：每个事件的 start/end 与按清单块序拼回的原文。
        for ordinal, event in enumerate(manifest['events']):
            rebuilt = b''.join(
                body[manifest['blocks'][bid]['offset']:
                     manifest['blocks'][bid]['offset']
                     + manifest['blocks'][bid]['size']]
                for bid in event['blocks'])
            assert rebuilt == blob[event['start']:event['end']] \
                == event_blobs[ordinal]
        print('全部 %d 个事件的 start/end 偏移与逐字节原文核对通过；'
              '重复事件共用块但序号/源范围不同。' % len(event_blobs))

        remote = FaultRemote(body, manifest)

        print()
        print('=' * 78)
        print('二、打乱顺序的小批次（足额额度，JSON 往返清单）')
        print('=' * 78)
        shuffled = list(range(len(event_blobs)))
        random.Random(42).shuffle(shuffled)
        remote.calls.clear()
        run_batch('打乱批次', manifest, remote, tuple(shuffled[:8]),
                  4 * 1024 * 1024, roles, event_blobs)

        print()
        print('=' * 78)
        print('三、出口额度边界：事件 1 可预留，事件 5 只差 1 字节，')
        print('    后面复用已预留块的重复事件 12 与独立小事件 14 仍接纳')
        print('=' * 78)
        remote = FaultRemote(body, manifest)
        tight = run_batch(
            '紧额度批次（Q=%d = 240+240-1）' % BOUNDARY_QUOTA,
            manifest, remote, BOUNDARY_ORDINALS, BOUNDARY_QUOTA,
            roles, event_blobs)
        statuses = {o: s for o, s, _d in tight}
        assert statuses[1] == SEEK_OK
        assert statuses[5] == SEEK_OVER_BUDGET
        assert statuses[12] == SEEK_OK
        assert statuses[14] == SEEK_OK

        print()
        print('=' * 78)
        print('四、加足额度重试同一查询：所需 5 个块各只请求一次，')
        print('    事件 1/12 共用的头块与堆栈块也只请求一次')
        print('=' * 78)
        remote_full = FaultRemote(body, manifest)
        full = run_batch('足额重试', manifest, remote_full,
                         BOUNDARY_ORDINALS, 4 * 1024 * 1024,
                         roles, event_blobs)
        assert all(s == SEEK_OK for _o, s, _d in full)
        assert len(remote_full.calls) == len(set(remote_full.call_block_ids()))

        print()
        print('=' * 78)
        print('五、远端只改坏一块（事件 1/12 共用的堆栈块）的最后一个字节')
        print('=' * 78)
        stack_bid = manifest['events'][1]['blocks'][1]
        remote_corrupt = FaultRemote(body, manifest)
        remote_corrupt.corrupt_block_last_byte(stack_bid)
        corrupted = run_batch(
            '坏块批次（紧额度，决策与请求范围不变）',
            manifest, remote_corrupt, BOUNDARY_ORDINALS, BOUNDARY_QUOTA,
            roles, event_blobs)
        cstatus = {o: s for o, s, _d in corrupted}
        assert cstatus[1] == SEEK_UNAVAILABLE
        assert cstatus[12] == SEEK_UNAVAILABLE
        assert cstatus[5] == SEEK_OVER_BUDGET
        assert cstatus[14] == SEEK_OK
        # 请求范围与干净紧额度批次完全一致。
        clean_ranges = sorted(
            (manifest['blocks'][b]['offset'], manifest['blocks'][b]['size'])
            for b in set(manifest['events'][1]['blocks']
                         + manifest['events'][12]['blocks']
                         + [manifest['events'][SINGLE_ORDINAL]['blocks'][0]]))
        assert sorted(remote_corrupt.calls) == clean_ranges

        print()
        print('=' * 78)
        print('六、短读与 OSError 走同一故障边界；移除故障后原查询恢复')
        print('=' * 78)
        for fault_name, inject in (
                ('短读', lambda r: r.set_short_read(stack_bid)),
                ('OSError', lambda r: r.set_oserror(stack_bid))):
            remote_fault = FaultRemote(body, manifest)
            inject(remote_fault)
            faulty = run_batch('注入%s（堆栈块 %d）' % (fault_name, stack_bid),
                               manifest, remote_fault, BOUNDARY_ORDINALS,
                               BOUNDARY_QUOTA, roles, event_blobs)
            fstatus = {o: s for o, s, _d in faulty}
            assert fstatus[1] == SEEK_UNAVAILABLE
            assert fstatus[12] == SEEK_UNAVAILABLE
            assert fstatus[5] == SEEK_OVER_BUDGET
            assert fstatus[14] == SEEK_OK
        remote_recover = FaultRemote(body, manifest)  # 干净正文
        recovered = run_batch('故障移除后原查询恢复', manifest,
                              remote_recover, BOUNDARY_ORDINALS,
                              BOUNDARY_QUOTA, roles, event_blobs)
        rstatus = {o: s for o, s, _d in recovered}
        assert rstatus[1] == SEEK_OK and rstatus[12] == SEEK_OK
        assert rstatus[14] == SEEK_OK and rstatus[5] == SEEK_OVER_BUDGET

        print()
        print('=' * 78)
        print('七、构建期错误：合法头后接半行 / 源回调明确位置短读')
        print('=' * 78)
        # 先在同一目标放一份可读的既有归档。
        good_target = os.path.join(tmp, 'same-target.body')
        good_reader, _ = make_source_reader(blob)
        build_seek_archive(good_reader, good_target, size=len(blob))
        good_bytes = open(good_target, 'rb').read()

        half_line = b'INFO\tcomplete valid event\n  one continuation\nINFO\thalf header without newline'
        bad_reader, _ = make_source_reader(half_line)
        try:
            build_seek_archive(bad_reader, good_target, size=len(half_line))
        except SeekArchiveError as error:
            print('半行构建被拒：reason=%s' % error.reason)
            assert error.reason == INVALID_LOG
        assert open(good_target, 'rb').read() == good_bytes
        print('  原目标仍为构建前的完整归档（%d 字节），临时数据已清理'
              % len(good_bytes))

        short_blob = blob
        short_reader, short_stats = make_source_reader(
            short_blob, short_at=30)
        try:
            build_seek_archive(short_reader, good_target, size=len(short_blob))
        except SeekArchiveError as error:
            print('回调短读构建被拒：reason=%s（源请求 %d 次）'
                  % (error.reason, short_stats['requests']))
            assert error.reason == READ_FAILED
        assert open(good_target, 'rb').read() == good_bytes
        leftovers = [n for n in os.listdir(tmp)
                     if n.startswith('.seek-archive-')]
        assert not leftovers
        print('  原目标仍可读且内容不变；目录中无 .seek-archive-* 临时文件')

    print()
    print('=' * 78)
    print('八、Linux 32 MiB 规模场景（子进程独立测量 RSS）')
    print('=' * 78)
    scale_dir = tempfile.mkdtemp(prefix='seek-scale-demo-')
    proc = subprocess.run([sys.executable, '-I', WORKER, scale_dir],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          check=False, timeout=180)
    sys.stdout.write(proc.stdout.decode('utf-8', 'replace'))
    if proc.returncode != 0:
        raise SystemExit('规模场景 worker 失败，退出码 %d' % proc.returncode)
    print('演示完成：所有功能断言与规模预算均通过。')


if __name__ == '__main__':
    main()
