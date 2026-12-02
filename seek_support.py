"""测试/演示替身：小规模四事件组日志夹具与可注入故障的远端范围读取器。

夹具形状对应验收第一项：若干组各四条多行事件，每条头不同，同组四条复用
同一份三行堆栈，组间堆栈不同；另加一条与既有事件逐字节相同的重复事件、
一条含多字节字符的事件和一条单行头事件（用于额度边界里的独立小依赖）。
"""
import os

KIB = 1024

GROUP_COUNT = 3
EVENTS_PER_GROUP = 4
DUP_SOURCE_ORDINAL = 1          # G0 的第 2 条事件
MULTI_ORDINAL = 13
SINGLE_ORDINAL = 14

HEADER_WIDTH = 48               # 每条组事件头物理行的精确字节数（含换行）
STACK_LINE_WIDTH = 64           # 每条堆栈续行的精确字节数（含换行）
STACK_LINES = 3
STACK_BLOCK_SIZE = STACK_LINE_WIDTH * STACK_LINES   # 192
HEADER_BLOCK_SIZE = HEADER_WIDTH                    # 48
SINGLE_HEADER_WIDTH = 32

# 额度边界查询的请求优先次序。
BOUNDARY_ORDINALS = (1, 5, 12, SINGLE_ORDINAL)
# Q_TIGHT = 事件1 的 240 + 事件5 所需 240 - 1：事件5 恰好差 1 字节。
BOUNDARY_QUOTA = (HEADER_BLOCK_SIZE + STACK_BLOCK_SIZE) * 2 - 1


def make_line(prefix, width, fill_byte=b'x'):
    """构造一条恰好 *width* 字节（含末尾 ``\\n``）的物理行。

    *prefix* 不含换行；其余位置用确定性的 *fill_byte* 重复填充。
    """
    prefix = bytes(prefix)
    if len(prefix) + 1 > width:
        raise ValueError('prefix longer than line width')
    fill_len = width - 1 - len(prefix)
    if fill_len:
        unit = bytes(fill_byte) or b' '
        fill = (unit * ((fill_len // len(unit)) + 1))[:fill_len]
    else:
        fill = b''
    return prefix + fill + b'\n'


def build_small_fixture():
    """返回 ``(blob, event_blobs, roles)``。

    ``event_blobs[i]`` 是第 i 个事件的原始字节；``roles[i]`` 描述其来源。
    """
    levels = (b'INFO', b'WARN', b'ERROR')
    event_blobs = []
    roles = []
    for group in range(GROUP_COUNT):
        stack = b''.join(
            make_line(b'  stack g%d frame %d' % (group, frame),
                      STACK_LINE_WIDTH, bytes([ord('a') + group]))
            for frame in range(STACK_LINES))
        for event in range(EVENTS_PER_GROUP):
            header = make_line(
                b'%s\tg%d-e%d distinct header'
                % (levels[event % len(levels)], group, event),
                HEADER_WIDTH, bytes([ord('A') + event + group]))
            event_blobs.append(header + stack)
            roles.append(('group', group, event))
    # 与 G0e1（序号 1）逐字节相同的重复事件：不同序号、不同源范围、同块。
    event_blobs.append(event_blobs[DUP_SOURCE_ORDINAL])
    roles.append(('dup', DUP_SOURCE_ORDINAL))
    # 含多字节字符（中文、假名、4 字节 emoji）的事件。
    multi = (
        'ERROR\t多字节事件 αβγ — 中文值班线\n'
        '  堆栈帧 α：ユニコードと中文\n'
        '  堆栈帧 β：emoji 😀 结束\n'
    ).encode('utf-8')
    event_blobs.append(multi)
    roles.append(('multi',))
    # 只有一条头行的独立小事件：单块依赖，用于边界批次里的后续接纳。
    event_blobs.append(make_line(b'INFO\tsingle header only',
                                 SINGLE_HEADER_WIDTH, b'z'))
    roles.append(('single',))
    return b''.join(event_blobs), event_blobs, roles


def make_source_reader(blob, *, fail_at=None, short_at=None, stats=None):
    """把内存快照包成带故障注入的构建源 ``read_at``。

    ``fail_at`` 所在请求抛 :class:`OSError`；``short_at`` 所在请求只回一半。
    """
    calls = stats if stats is not None else {'requests': 0, 'bytes': 0}

    def read_at(offset, count):
        calls['requests'] += 1
        calls['bytes'] += count
        if fail_at is not None and offset <= fail_at < offset + count:
            raise OSError('injected source read failure at %d' % fail_at)
        if short_at is not None and offset <= short_at < offset + count:
            return blob[offset:offset + max(1, count // 2)]
        return blob[offset:offset + count]

    return read_at, calls


class FaultRemote:
    """归档正文的远端范围读取替身，记录全部请求并支持块级故障注入。

    底层用可改写的 bytearray 模拟对象存储；``calls`` 保存每次
    ``(offset, count)``。故障按清单块号注入：``oserror_blocks`` 抛 OSError，
    ``short_blocks`` 返回短读，``corrupt`` 通过 :meth:`corrupt_block` 翻转
    块末字节造成摘要不符。
    """

    def __init__(self, body, manifest):
        self.good_body = bytes(body)
        self.body = bytearray(body)
        self.manifest = manifest
        self.calls = []
        self.oserror_blocks = set()
        self.short_blocks = set()
        self._range_to_block = {}
        for block_id, record in enumerate(manifest['blocks']):
            self._range_to_block[(record['offset'], record['size'])] = block_id

    def block_id_for(self, offset, count):
        return self._range_to_block.get((offset, count))

    def block_range(self, block_id):
        record = self.manifest['blocks'][block_id]
        return record['offset'], record['size']

    def corrupt_block_last_byte(self, block_id):
        offset, size = self.block_range(block_id)
        self.body[offset + size - 1] ^= 0xFF

    def restore_body(self):
        self.body = bytearray(self.good_body)

    def set_oserror(self, block_id):
        self.oserror_blocks.add(block_id)

    def set_short_read(self, block_id):
        self.short_blocks.add(block_id)

    def clear_faults(self):
        self.oserror_blocks.clear()
        self.short_blocks.clear()
        self.restore_body()

    def read_at(self, offset, count):
        self.calls.append((offset, count))
        block_id = self.block_id_for(offset, count)
        if block_id is not None and block_id in self.oserror_blocks:
            raise OSError('injected remote OSError for block %d' % block_id)
        if block_id is not None and block_id in self.short_blocks:
            return bytes(self.body[offset:offset + max(1, count // 2)])
        return bytes(self.body[offset:offset + count])

    def call_block_ids(self):
        return [self.block_id_for(o, c) for o, c in self.calls]


def file_range_reader(path):
    """返回基于本地文件 ``os.pread`` 的精确范围读取回调与请求计数。"""
    stats = {'requests': 0, 'bytes': 0, 'peak': 0}
    fd = os.open(path, os.O_RDONLY)

    def read_at(offset, count):
        stats['requests'] += 1
        stats['bytes'] += count
        stats['peak'] = max(stats['peak'], count)
        pieces = []
        remaining = count
        position = offset
        while remaining:
            chunk = os.pread(fd, remaining, position)
            if not chunk:
                raise OSError('short pread at %d' % position)
            pieces.append(chunk)
            remaining -= len(chunk)
            position += len(chunk)
        return b''.join(pieces)

    read_at.fd = fd  # type: ignore[attr-defined]
    return read_at, stats


def close_file_reader(read_at):
    fd = getattr(read_at, 'fd', None)
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass
