"""Assemble multiline events while following an application-owned rotating file."""
import os
from dataclasses import dataclass
from pathlib import Path


class LogDiscontinuity(Exception):
    pass


@dataclass(frozen=True)
class Event:
    generation: int
    level: str
    lines: tuple


class Collector:
    def __init__(self, path, *, max_line=4096, max_event_bytes=16384):
        if not 32 <= max_line <= max_event_bytes:
            raise ValueError('invalid line and event limits')
        self.path = Path(path)
        self.max_line = max_line
        self.max_event_bytes = max_event_bytes
        self._source = self.path.open('rb')
        self._generation = 0
        self._level = None
        self._lines = ()
        self._bytes = 0

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self._source.close()

    def _event(self):
        return Event(self._generation, self._level, self._lines)

    def poll(self, limit=64):
        """Return completed events and hold the tail event until its boundary is known."""
        if not 1 <= limit <= 1024:
            raise ValueError('line limit must be between 1 and 1024')
        start = self._source.tell()
        if os.fstat(self._source.fileno()).st_size < start:
            raise LogDiscontinuity('active log was truncated')
        saved = self._level, self._lines, self._bytes
        completed = []
        try:
            for _ in range(limit):
                mark = self._source.tell()
                raw = self._source.readline(self.max_line + 1)
                if len(raw) > self.max_line:
                    raise LogDiscontinuity('line exceeded limit')
                if not raw.endswith(b'\n'):
                    self._source.seek(mark)
                    break
                text = raw[:-1].decode('utf-8')
                level, sep, content = text.partition('\t')
                if level in {'INFO', 'WARN', 'ERROR'} and sep:
                    if self._level is not None:
                        completed.append(self._event())
                    self._level, self._lines, self._bytes = level, (content,), len(raw)
                elif text.startswith((' ', '\t')) and self._level is not None:
                    if self._bytes + len(raw) > self.max_event_bytes:
                        raise LogDiscontinuity('event exceeded byte limit')
                    self._lines += (text,)
                    self._bytes += len(raw)
                else:
                    raise LogDiscontinuity('continuation without an event or invalid header')
        except (UnicodeError, OSError, LogDiscontinuity):
            self._source.seek(start)
            self._level, self._lines, self._bytes = saved
            raise
        return tuple(completed)

    def rotate(self):
        """Switch after the application confirms the old file is sealed and polled to EOF."""
        previous = os.fstat(self._source.fileno())
        if previous.st_size != self._source.tell():
            raise LogDiscontinuity('old generation has unread bytes')
        candidate = self.path.open('rb')
        current = os.fstat(candidate.fileno())
        if (previous.st_dev, previous.st_ino) == (current.st_dev, current.st_ino):
            candidate.close()
            raise LogDiscontinuity('replacement file is not installed')
        trailing = () if self._level is None else (self._event(),)
        self._source.close()
        self._source = candidate
        self._generation += 1
        self._level, self._lines, self._bytes = None, (), 0
        return trailing
