import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import exercise
from tail import Collector, Event, LogDiscontinuity


class TailTests(unittest.TestCase):
    def test_delayed_old_write_survives_rename(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(exercise(Path(tmp)), ((Event(0, 'INFO', ('started',)),),
                             'old generation has unread bytes',
                             (Event(0, 'ERROR', ('timeout', '  at backend.read')),),
                             (Event(1, 'WARN', ('new file',)),)))

    def test_partial_line_and_retry_after_bad_header(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'active.log'
            path.write_bytes(b'INFO\tfirst\nWARN\tsec')
            with Collector(path) as collector:
                self.assertEqual(collector.poll(), ())
                with path.open('ab') as writer:
                    writer.write(b'ond\nnot a header\n')
                with self.assertRaises(LogDiscontinuity):
                    collector.poll()
                with path.open('r+b') as writer:
                    writer.truncate(len(b'INFO\tfirst\nWARN\tsecond\n'))
                self.assertEqual(collector.poll(), (Event(0, 'INFO', ('first',)),))
