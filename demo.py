from pathlib import Path
from tempfile import TemporaryDirectory

from tail import Collector, Event, LogDiscontinuity


def exercise(root):
    active = root / 'service.log'
    with active.open('wb') as writer, Collector(active) as collector:
        writer.write(b'INFO\tstarted\nERROR\ttimeout\n')
        writer.flush()
        initial = collector.poll()
        active.rename(root / 'service.log.1')
        active.write_bytes(b'WARN\tnew file\nINFO\tready\n')
        writer.write(b'  at backend.read\n')
        writer.flush()
        try:
            collector.rotate()
        except LogDiscontinuity as error:
            early = str(error)
        else:
            raise AssertionError('unread old data allowed during handoff')
        writer.close()
        assert collector.poll() == ()
        trailing = collector.rotate()
        new = collector.poll()
    return initial, early, trailing, new


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        result = exercise(Path(tmp))
        assert result == ((Event(0, 'INFO', ('started',)),), 'old generation has unread bytes',
                          (Event(0, 'ERROR', ('timeout', '  at backend.read')),),
                          (Event(1, 'WARN', ('new file',)),)), result
        print('initial=%s blocked=%r sealed=%s new=%s' % result)
