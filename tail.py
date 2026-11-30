"""Assemble multiline events while following an application-owned rotating file."""
import io
import os
import stat as _stat
import tempfile
from dataclasses import dataclass
from pathlib import Path


class LogDiscontinuity(Exception):
    pass


class RotationError(Exception):
    """Named rejection raised by :class:`RotationCollector`.

    The machine-readable cause is available on the :attr:`reason` attribute.
    """

    def __init__(self, reason, message=None):
        super().__init__(message or reason)
        self.reason = reason


@dataclass(frozen=True)
class Event:
    generation: int
    level: str
    lines: tuple


# Named rejection reasons, exported so callers never hard-code strings.
DUP_SOURCE = 'duplicate_source'
RETENTION_FULL = 'retention_full'
UNREAD_BYTES = 'unread_bytes'
SEALED = 'sealed'
UNKNOWN_GENERATION = 'unknown_generation'
OPEN_ERROR = 'open_error'
READ_FAILED = 'read_failed'

_MAX_GENERATION_BYTES = 64 * 1024 * 1024
_MAX_GENERATION_EVENTS = 8192
_LEVELS = frozenset(('INFO', 'WARN', 'ERROR'))

__all__ = (
    'Collector',
    'Event',
    'LogDiscontinuity',
    'RotationCollector',
    'RotationError',
    'DUP_SOURCE',
    'RETENTION_FULL',
    'UNREAD_BYTES',
    'SEALED',
    'UNKNOWN_GENERATION',
    'OPEN_ERROR',
    'READ_FAILED',
)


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


@dataclass
class _Generation:
    generation: int
    ident: object                 # (st_dev, st_ino) of the source inode
    source: object                # unbuffered FileIO on the application-owned inode
    spill_path: object            # temp file staging undelivered bodies, or None
    spill_size: int = 0           # logical size of the spill file
    events: list = None           # (start, length, level, spill_pos, end)
    error_index: list = None      # event-index of every ERROR, file order
    cursor: int = 0               # parser byte offset inside the source file
    # Half-built tail event: [level, lines, byte_count, start, spill_pos].
    pending: object = None
    sealed: bool = False
    audit_done: int = 0           # events confirmed by the audit lane
    alert_done: int = 0           # ERROR entries confirmed by the alert lane
    active_spill: int = -1        # transient spill descriptor during scan/seal

    def __post_init__(self):
        if self.events is None:
            self.events = []
        if self.error_index is None:
            self.error_index = []

    def close(self):
        if self.source is not None:
            try:
                self.source.close()
            except OSError:
                pass
            self.source = None
        if self.spill_path is not None:
            try:
                os.unlink(self.spill_path)
            except FileNotFoundError:
                pass
            self.spill_path = None


class RotationCollector:
    """Collect rotating log generations for an audit lane and an alert lane.

    The application registers new files with :meth:`attach`, scans physical
    lines with :meth:`scan`, and seals a stopped writer with :meth:`seal`.
    Event bodies that still have to be delivered are staged in temporary
    files inside *workspace* instead of being held resident in memory.
    """

    def __init__(self, workspace, *, max_generations=2, max_line=4096,
                 max_event_bytes=16384):
        if not 2 <= max_generations <= 8:
            raise ValueError('max_generations must be between 2 and 8')
        if not 32 <= max_line <= max_event_bytes <= 16384:
            raise ValueError('invalid line and event limits')
        workspace = os.fspath(workspace)
        if not isinstance(workspace, str):
            raise ValueError('workspace must be a path-like object')
        if not os.path.isdir(workspace):
            raise ValueError('workspace must be an existing directory')
        if os.listdir(workspace):
            raise ValueError('workspace must be empty')
        self._workspace = workspace
        self.max_generations = max_generations
        self.max_line = max_line
        self.max_event_bytes = max_event_bytes
        self._generations = {}
        self._order = []              # generation ids still occupying a slot
        self._next_generation = 0
        self._id_to_generation = {}
        self._closed = False
        self._token_counter = 0
        # Global ERROR commit order: entries are (generation, event index).
        self._alert_log = []
        self._alert_head = 0
        # Single pending batch per lane.
        self._audit_pending = None    # (token, [(gen, first, last), ...])
        self._alert_pending = None    # (token, first_queue_pos, last_queue_pos)

    # -- context management ------------------------------------------------

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.close()

    def close(self):
        if self._closed:
            return
        for generation in list(self._generations.values()):
            generation.close()
        self._generations.clear()
        self._order.clear()
        self._id_to_generation.clear()
        self._alert_log.clear()
        self._alert_head = 0
        self._audit_pending = None
        self._alert_pending = None
        self._closed = True

    # -- small helpers -----------------------------------------------------

    def _require_open(self):
        if self._closed:
            raise RotationError(UNKNOWN_GENERATION, 'collector is closed')

    def _get(self, generation):
        gen = self._generations.get(generation)
        if gen is None:
            raise RotationError(UNKNOWN_GENERATION,
                                'generation %r is not retained' % (generation,))
        return gen

    def _new_token(self, lane):
        self._token_counter += 1
        return '%s-%010d' % (lane, self._token_counter)

    @property
    def retained_generations(self):
        """Generations still occupying a retention slot, ascending."""
        return tuple(sorted(self._order))

    def _open_spill(self, gen):
        if gen.active_spill >= 0:
            return gen.active_spill
        if gen.spill_path is None:
            fd, path = tempfile.mkstemp(prefix='gen%d-' % gen.generation,
                                        dir=self._workspace)
            gen.spill_path = path
            os.close(fd)
        gen.active_spill = os.open(gen.spill_path, os.O_RDWR | os.O_APPEND)
        return gen.active_spill

    def _close_active_spill(self, gen):
        if gen.active_spill >= 0:
            try:
                os.close(gen.active_spill)
            except OSError:
                pass
            gen.active_spill = -1

    # -- registration ------------------------------------------------------

    def attach(self, path):
        """Register *path* as the next, consecutively numbered generation."""
        self._require_open()
        path = os.fspath(path)
        if not isinstance(path, str):
            raise ValueError('path must be a path-like object')
        # Quota is checked first, ahead of the duplicate-inode check.
        if len(self._order) >= self.max_generations:
            raise RotationError(RETENTION_FULL, 'no free generation slot')
        try:
            st = os.stat(path)
        except OSError as error:
            raise RotationError(OPEN_ERROR, str(error)) from error
        if not _stat.S_ISREG(st.st_mode):
            raise ValueError('source must be a POSIX regular file')
        ident = (st.st_dev, st.st_ino)
        if ident in self._id_to_generation:
            raise RotationError(DUP_SOURCE, 'inode is already retained')
        if st.st_size > _MAX_GENERATION_BYTES:
            raise ValueError('generation exceeds 64 MiB')
        try:
            source = io.FileIO(path, mode='r')
        except OSError as error:
            raise RotationError(OPEN_ERROR, str(error)) from error
        try:
            fst = os.fstat(source.fileno())
            if (fst.st_dev, fst.st_ino) != ident:
                raise RotationError(OPEN_ERROR, 'source changed during attach')
        except RotationError:
            source.close()
            raise
        generation = self._next_generation
        gen = _Generation(generation=generation, ident=ident, source=source,
                          spill_path=None)
        self._generations[generation] = gen
        self._order.append(generation)
        self._id_to_generation[ident] = generation
        self._next_generation += 1
        return generation

    # -- scanning ----------------------------------------------------------

    def scan(self, generation, limit=64):
        """Read at most *limit* complete physical lines from one generation.

        Returns the number of events that became complete during this call.
        Any malformed line, limit breach or read failure restores the cursor,
        the half-built event and both lanes' deliverable ranges to their
        state before the call.
        """
        self._require_open()
        if not isinstance(generation, int) or isinstance(generation, bool):
            raise ValueError('generation must be an int')
        if not 1 <= limit <= 1024:
            raise ValueError('line limit must be between 1 and 1024')
        gen = self._get(generation)
        if gen.sealed:
            raise RotationError(SEALED, 'generation %d is sealed' % generation)

        savepoint = self._savepoint(gen)
        completed = 0
        try:
            for _ in range(limit):
                consumed, committed = self._consume_line(gen)
                if not consumed:
                    break
                if committed:
                    completed += 1
        except OSError as error:
            self._rollback(gen, savepoint)
            raise RotationError(READ_FAILED, str(error)) from error
        except BaseException:
            self._rollback(gen, savepoint)
            raise
        finally:
            self._close_active_spill(gen)
        return completed

    def _savepoint(self, gen):
        return {
            'cursor': gen.cursor,
            'pending': _copy_pending(gen.pending),
            'events': len(gen.events),
            'errors': len(gen.error_index),
            'alert_log': len(self._alert_log),
            'spill_size': gen.spill_size,
        }

    def _rollback(self, gen, savepoint):
        gen.cursor = savepoint['cursor']
        gen.source.seek(gen.cursor)
        gen.pending = _copy_pending(savepoint['pending'])
        del gen.events[savepoint['events']:]
        del gen.error_index[savepoint['errors']:]
        del self._alert_log[savepoint['alert_log']:]
        if gen.active_spill >= 0 and gen.spill_size != savepoint['spill_size']:
            os.ftruncate(gen.active_spill, savepoint['spill_size'])
            os.lseek(gen.active_spill, savepoint['spill_size'], os.SEEK_SET)
        gen.spill_size = savepoint['spill_size']

    def _consume_line(self, gen):
        """Consume one complete physical line.

        Returns ``(consumed, committed)``: ``consumed`` is False when a half
        line is seen and the cursor stays at its start, and ``committed``
        reports whether the line closed a pending event.
        """
        mark = gen.source.tell()
        if mark != gen.cursor:
            gen.source.seek(gen.cursor)
            mark = gen.cursor
        raw = gen.source.readline(self.max_line + 1)
        if len(raw) > self.max_line:
            gen.source.seek(mark)
            raise LogDiscontinuity('line exceeded limit')
        if not raw.endswith(b'\n'):
            # Half line (or EOF): rewind to the start of that line.
            gen.source.seek(mark)
            return False, False
        gen.cursor = mark + len(raw)
        if gen.cursor > _MAX_GENERATION_BYTES:
            raise LogDiscontinuity('generation exceeds 64 MiB')
        text = raw[:-1].decode('utf-8')
        level, sep, content = text.partition('\t')
        if level in _LEVELS and sep:
            committed = gen.pending is not None
            if committed:
                # The pending event ends where this new header begins.
                self._commit_pending(gen, mark)
            if len(gen.events) >= _MAX_GENERATION_EVENTS:
                raise LogDiscontinuity('generation event limit reached')
            spill = self._open_spill(gen)
            spill_pos = gen.spill_size
            os.write(spill, raw)
            gen.spill_size += len(raw)
            gen.pending = [level, (content,), len(raw), mark, spill_pos]
            return True, committed
        if text.startswith((' ', '\t')) and gen.pending is not None:
            if gen.pending[2] + len(raw) > self.max_event_bytes:
                raise LogDiscontinuity('event exceeded byte limit')
            spill = self._open_spill(gen)
            os.write(spill, raw)
            gen.spill_size += len(raw)
            gen.pending[1] += (text,)
            gen.pending[2] += len(raw)
            return True, False
        raise LogDiscontinuity('continuation without an event or invalid header')

    def _commit_pending(self, gen, end):
        level, lines, byte_count, start, spill_pos = gen.pending
        gen.events.append((start, end - start, level, spill_pos, end))
        if level == 'ERROR':
            gen.error_index.append(len(gen.events) - 1)
            self._alert_log.append((gen.generation, len(gen.events) - 1))
        gen.pending = None

    # -- sealing -----------------------------------------------------------

    def seal(self, generation):
        """Seal a generation after its writer stopped.

        Succeeds only at a complete-line EOF, committing the tail event.
        Returns 1 when a tail event was committed, 0 on an empty tail.
        """
        self._require_open()
        if not isinstance(generation, int) or isinstance(generation, bool):
            raise ValueError('generation must be an int')
        gen = self._get(generation)
        if gen.sealed:
            raise RotationError(SEALED, 'generation %d is sealed' % generation)

        savepoint = self._savepoint(gen)
        committed_tail = 0
        try:
            # Drain every remaining complete physical line in one transaction.
            while True:
                try:
                    size = os.fstat(gen.source.fileno()).st_size
                except OSError as error:
                    raise RotationError(READ_FAILED, str(error)) from error
                if gen.cursor >= size:
                    break
                consumed, _committed = self._consume_line(gen)
                if not consumed:
                    # A half line is still sitting before EOF.
                    self._rollback(gen, savepoint)
                    raise RotationError(UNREAD_BYTES,
                                        'generation %d has unread bytes'
                                        % generation)
            if gen.pending is not None:
                self._commit_pending(gen, gen.cursor)
                committed_tail = 1
            gen.sealed = True
            # A generation without events owes neither lane anything and can
            # be released immediately.
            self._release_finished()
        except RotationError:
            raise
        except (OSError, UnicodeError, LogDiscontinuity) as error:
            self._rollback(gen, savepoint)
            if isinstance(error, OSError):
                raise RotationError(READ_FAILED, str(error)) from error
            raise LogDiscontinuity(str(error)) from error
        finally:
            self._close_active_spill(gen)
        return committed_tail

    # -- delivery ----------------------------------------------------------

    def read(self, lane, limit=16):
        """Return ``(token, records)`` for the next batch, or ``None``."""
        self._require_open()
        if lane not in ('audit', 'alert'):
            raise ValueError('lane must be "audit" or "alert"')
        if not 1 <= limit <= 64:
            raise ValueError('read limit must be between 1 and 64')
        if lane == 'audit':
            return self._read_audit(limit)
        return self._read_alert(limit)

    def _read_audit(self, limit):
        if self._audit_pending is not None:
            token, slices = self._audit_pending
            return token, self._build_audit_records(slices)
        if not self._order:
            return None
        # Audit never crosses the front generation: while the earliest
        # retained generation is not finished, every later generation stays
        # out of reach. Each batch stays inside one generation, so an ack maps
        # directly onto that generation's progress.
        gen = self._generations[min(self._order)]
        first = gen.audit_done
        available = len(gen.events) - first
        if available == 0:
            return None
        last = min(len(gen.events), first + limit)
        slices = [(gen, first, last)]
        # Build before publishing the batch so a body-read failure leaves
        # lane progress, batches and retention untouched.
        records = self._build_audit_records(slices)
        token = self._new_token('audit')
        self._audit_pending = (token, slices)
        return token, tuple(records)

    def _build_audit_records(self, slices):
        records = []
        for gen, first, last in slices:
            for index in range(first, last):
                records.append(self._record_for(gen, index))
        return tuple(records)

    def _read_alert(self, limit):
        if self._alert_pending is not None:
            token, first, last = self._alert_pending
            return token, self._build_alert_records(first, last)
        first = self._alert_head
        last = min(len(self._alert_log), first + limit)
        if first >= last:
            return None
        records = self._build_alert_records(first, last)
        token = self._new_token('alert')
        self._alert_pending = (token, first, last)
        return token, tuple(records)

    def _build_alert_records(self, first, last):
        records = []
        for position in range(first, last):
            generation, index = self._alert_log[position]
            gen = self._generations[generation]
            records.append(self._record_for(gen, index))
        return tuple(records)

    def _record_for(self, gen, index):
        start, length, level, spill_pos, end = gen.events[index]
        event = self._load_event(gen, length=length, level=level,
                                 spill_pos=spill_pos)
        return start, event

    def _load_event(self, gen, *, length, level, spill_pos):
        if gen.spill_path is None:
            raise RotationError(READ_FAILED, 'staged data is missing')
        try:
            fd = os.open(gen.spill_path, os.O_RDONLY)
            try:
                data = _pread(fd, length, spill_pos)
            finally:
                os.close(fd)
            lines = [chunk.decode('utf-8') for chunk in data.split(b'\n') if chunk]
        except OSError as error:
            raise RotationError(READ_FAILED, str(error)) from error
        except UnicodeError as error:
            raise RotationError(READ_FAILED, 'staged data is not valid UTF-8') from error
        header, sep, content = lines[0].partition('\t')
        lines[0] = content
        return Event(gen.generation, level, tuple(lines))

    # -- acknowledgement ---------------------------------------------------

    def ack(self, lane, token):
        """Acknowledge the lane's current pending batch; ``True`` on match."""
        self._require_open()
        if lane not in ('audit', 'alert'):
            raise ValueError('lane must be "audit" or "alert"')
        if not isinstance(token, str):
            raise ValueError('token must be a string')
        if lane == 'audit':
            return self._ack_audit(token)
        return self._ack_alert(token)

    def _ack_audit(self, token):
        if self._audit_pending is None:
            return False
        pending_token, slices = self._audit_pending
        if pending_token != token:
            return False
        for gen, first, last in slices:
            gen.audit_done = last
        self._audit_pending = None
        self._release_finished()
        return True

    def _ack_alert(self, token):
        if self._alert_pending is None:
            return False
        pending_token, first, last = self._alert_pending
        if pending_token != token:
            return False
        for position in range(first, last):
            generation, _index = self._alert_log[position]
            self._generations[generation].alert_done += 1
        self._alert_head = last
        self._alert_pending = None
        self._release_finished()
        return True

    def _release_finished(self):
        finished = []
        for generation in self._order:
            gen = self._generations[generation]
            audit_complete = gen.audit_done >= len(gen.events)
            alert_complete = gen.alert_done >= len(gen.error_index)
            if gen.sealed and audit_complete and alert_complete:
                finished.append(generation)
        for generation in finished:
            gen = self._generations.pop(generation)
            self._order.remove(generation)
            self._id_to_generation.pop(gen.ident, None)
            gen.close()
        if finished:
            # Drop the released generations' entries from the global ERROR
            # queue so it cannot grow without bound across rotations.
            kept = {g for g in self._order}
            pending_length = 0
            if self._alert_pending is not None:
                _token, first, last = self._alert_pending
                pending_length = last - first
            self._alert_log = [entry for entry in self._alert_log[self._alert_head:]
                               if entry[0] in kept]
            self._alert_head = 0
            if self._alert_pending is not None:
                token, _first, _last = self._alert_pending
                # A pending batch is always the queue head and stays intact.
                self._alert_pending = (token, 0, pending_length)


def _copy_pending(pending):
    if pending is None:
        return None
    level, lines, byte_count, start, spill_pos = pending
    return [level, tuple(lines), byte_count, start, spill_pos]


def _pread(fd, length, offset):
    chunks = []
    remaining = length
    position = offset
    while remaining > 0:
        chunk = os.pread(fd, remaining, position)
        if not chunk:
            raise RotationError(READ_FAILED, 'staged data is truncated')
        chunks.append(chunk)
        remaining -= len(chunk)
        position += len(chunk)
    return b''.join(chunks)
