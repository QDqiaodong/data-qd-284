"""Assemble multiline events while following an application-owned rotating file."""
import fcntl
import hashlib
import io
import itertools
import json
import os
import re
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
    'EvidenceError',
    'INVALID_LOG',
    'WRITE_FAILED',
    'INCIDENT_MISSING',
    'INCIDENT_OPEN',
    'INCIDENT_INTERRUPTED',
    'INCIDENT_CLOSED',
    'EVIDENCE_WRITTEN',
    'EVIDENCE_INCOMPLETE',
    'EVIDENCE_OVER_BUDGET',
    'scan_coverage',
    'export_evidence',
    'ArchiveReplica',
    'ReplicaError',
    'BLOCK_UNAVAILABLE',
    'LOCAL_IO',
    'TraceError',
    'TRACE_CLOCK_INCONSISTENT',
    'TRACE_MATCHED',
    'TRACE_NO_BACKEND',
    'TRACE_UNKNOWN',
    'calibrate_clocks',
    'correlate_timeouts',
    'ArchiveRelay',
    'RelayError',
    'CONFLICT',
    'RECEIVER_IO',
    'build_seek_archive',
    'read_seek_events',
    'SeekArchiveError',
    'SEEK_OK',
    'SEEK_OVER_BUDGET',
    'SEEK_UNAVAILABLE',
)


# ---------------------------------------------------------------------------
# Sealed-log archive relay: recycle sources, hold out-of-order generations,
# expose only the consecutive public prefix
# ---------------------------------------------------------------------------

CONFLICT = 'conflict'
# invalid_log / retention_full / local_io reuse the constants above.
RECEIVER_IO = 'receiver_io'

_RELAY_MAX_GENERATION = 31
_RELAY_MAX_BODY = 4 * 1024 * 1024
_RELAY_MAX_SLOTS = 2
_RELAY_WORKSPACE_BUDGET = 2 * _RELAY_MAX_BODY + 64 * 1024
_RELAY_STATE = 'relay-state.json'
_RELAY_LOCK = 'relay.lock'
_RELAY_BODIES = 'bodies'
_RELAY_TMP_PREFIX = '.retain-'
_RELAY_READ_CHUNK = 65536
_RELAY_WORK_FILES = frozenset((_RELAY_STATE, _RELAY_LOCK, _RELAY_BODIES))
_HEX64_RELAY_RE = re.compile(r'^[0-9a-f]{64}\Z')


class RelayError(Exception):
    """Named rejection raised by :class:`ArchiveRelay`.

    The machine-readable cause is available on the :attr:`reason` attribute:
    :data:`INVALID_LOG` for a malformed or incomplete sealed log,
    :data:`CONFLICT` when a generation is re-handed over with different
    content, :data:`RETENTION_FULL` when both unpublished slots are occupied,
    :data:`LOCAL_IO` for workspace/source I/O failures and
    :data:`RECEIVER_IO` for any failure reported by the receiver.
    """

    def __init__(self, reason, message=None):
        super().__init__(message or reason)
        self.reason = reason


class ArchiveRelay:
    """Take over sealed log generations and publish their consecutive prefix.

    ``retain`` validates and keeps a stopped writer's regular file inside the
    exclusive *workspace*, stages the identical bytes with the *receiver* and
    only then hands the caller the recycling permit. Generations may arrive in
    any order; the receiver-side archive becomes visible strictly from
    generation 0 upwards through :meth:`flush`. Every receiver action is
    reconciled against the receiver's own durable state on the next call, so a
    lost ``stage``/``publish`` receipt never triggers a duplicate publication.
    Obligations survive ``close`` and hard process exits because the bodies and
    the state record are fsynced inside *workspace* before any receiver call.
    """

    def __init__(self, workspace, receiver):
        for name in ('staged', 'stage', 'published', 'publish'):
            if not callable(getattr(receiver, name, None)):
                raise ValueError('receiver must implement %s()' % name)
        workspace = os.fspath(workspace)
        if not isinstance(workspace, str):
            raise ValueError('workspace must be a path-like object')
        if not os.path.isdir(workspace):
            raise ValueError('workspace must be an existing directory')
        self._workspace = workspace
        self._receiver = receiver
        self._bodies_dir = os.path.join(workspace, _RELAY_BODIES)
        self._state_path = os.path.join(workspace, _RELAY_STATE)
        self._lock_path = os.path.join(workspace, _RELAY_LOCK)
        self._closed = False

        try:
            # An exclusive lock enforces the single-live-instance contract.
            self._lock_fd = os.open(self._lock_path,
                                    os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                os.close(self._lock_fd)
                self._lock_fd = None
                raise RuntimeError(
                    'another ArchiveRelay instance is open on this workspace'
                ) from error

            entries = set(os.listdir(workspace))
            entries.discard(_RELAY_LOCK)
            if not entries:
                os.mkdir(self._bodies_dir)
                _fsync_dir(workspace)
                self._state = []
                self._write_state()
            else:
                unknown = entries.difference(_RELAY_WORK_FILES)
                if unknown:
                    raise ValueError('workspace contains foreign files: %r'
                                     % sorted(unknown))
                if not os.path.isdir(self._bodies_dir):
                    raise ValueError('workspace layout is not an archive '
                                     'relay workspace')
                self._state = self._recover()
        except RelayError:
            self._release_lock()
            raise
        except ValueError:
            self._release_lock()
            raise
        except OSError as error:
            self._release_lock()
            raise RelayError(LOCAL_IO, str(error)) from error

    # -- context management ------------------------------------------------

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.close()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._release_lock()

    def _release_lock(self):
        lock_fd = getattr(self, '_lock_fd', None)
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(lock_fd)
            except OSError:
                pass
            self._lock_fd = None

    def _require_open(self):
        if self._closed:
            raise RuntimeError('ArchiveRelay is closed')

    # -- durable state and crash recovery ----------------------------------

    def _recover(self):
        """Reload retained generations and reconcile them with body files."""
        try:
            body_names = set(os.listdir(self._bodies_dir))
            # Hard exits can leave our own staging temp files behind.
            for name in list(body_names):
                if name.startswith(_RELAY_TMP_PREFIX):
                    self._unlink_quiet(os.path.join(self._bodies_dir, name))
                    body_names.discard(name)
            try:
                with open(self._state_path, 'r', encoding='utf-8') as handle:
                    document = json.load(handle)
            except FileNotFoundError:
                document = {'version': 1, 'retained': []}
        except OSError as error:
            raise RelayError(LOCAL_IO, str(error)) from error
        except ValueError as error:
            raise RelayError(LOCAL_IO,
                             'relay state is unreadable: %s' % error) from error
        if not isinstance(document, dict):
            raise RelayError(LOCAL_IO, 'relay state is corrupt')
        payload = document.get('retained')
        if not isinstance(payload, list):
            raise RelayError(LOCAL_IO, 'relay state is corrupt')
        state = []
        referenced = set()
        for record in payload:
            try:
                generation = record['generation']
                size = record['size']
                digest = record['sha256']
                body_name = record['body']
            except (KeyError, TypeError) as error:
                raise RelayError(LOCAL_IO,
                                 'relay state record is corrupt') from error
            if (isinstance(generation, bool)
                    or not isinstance(generation, int)
                    or not 0 <= generation <= _RELAY_MAX_GENERATION
                    or isinstance(size, bool) or not isinstance(size, int)
                    or not 1 <= size <= _RELAY_MAX_BODY
                    or not isinstance(digest, str)
                    or not _HEX64_RELAY_RE.match(digest)
                    or not isinstance(body_name, str)
                    or os.path.dirname(body_name)):
                raise RelayError(LOCAL_IO, 'relay state record is corrupt')
            body_path = os.path.join(self._bodies_dir, body_name)
            if body_name not in body_names:
                raise RelayError(LOCAL_IO,
                                 'retained body for generation %d is missing'
                                 % generation)
            try:
                actual_size, actual_digest = _hash_file(body_path)
            except OSError as error:
                raise RelayError(LOCAL_IO, str(error)) from error
            if actual_size != size or actual_digest != digest:
                raise RelayError(LOCAL_IO,
                                 'retained body for generation %d is corrupt'
                                 % generation)
            referenced.add(body_name)
            state.append({
                'generation': generation,
                'size': size,
                'sha256': digest,
                'body': body_name,
            })
        # Body files without a state record are crash residue: remove them.
        for body_name in body_names.difference(referenced):
            self._unlink_quiet(os.path.join(self._bodies_dir, body_name))
        return state

    def _write_state(self):
        tmp_path = self._state_path + '.tmp'
        try:
            fd = os.open(tmp_path,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, json.dumps(
                    {'version': 1, 'retained': self._state},
                    sort_keys=True).encode('utf-8'))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, self._state_path)
            _fsync_dir(self._workspace)
        except OSError as error:
            self._unlink_quiet(tmp_path)
            raise RelayError(LOCAL_IO, str(error)) from error

    @staticmethod
    def _unlink_quiet(path):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError:
            pass

    def _record(self, generation):
        for record in self._state:
            if record['generation'] == generation:
                return record
        return None

    def _workspace_used(self):
        total = 0
        for root, _dirs, files in os.walk(self._workspace):
            for name in files:
                total += os.lstat(os.path.join(root, name)).st_size
        return total

    # -- receiver reconciliation -------------------------------------------

    def _receiver_published(self):
        try:
            published = self._receiver.published()
        except OSError as error:
            raise RelayError(RECEIVER_IO, str(error)) from error
        if not isinstance(published, dict):
            raise RelayError(RECEIVER_IO,
                             'receiver.published() must return a dict')
        for generation, identity in published.items():
            self._check_identity(generation, identity)
        return published

    def _receiver_staged(self, generation):
        try:
            identity = self._receiver.staged(generation)
        except OSError as error:
            raise RelayError(RECEIVER_IO, str(error)) from error
        if identity is not None:
            self._check_identity(generation, identity)
        return identity

    @staticmethod
    def _check_identity(generation, identity):
        if (not isinstance(identity, tuple) or len(identity) != 2
                or isinstance(identity[0], bool)
                or not isinstance(identity[0], int)
                or not isinstance(identity[1], str)
                or not _HEX64_RELAY_RE.match(identity[1])):
            raise RelayError(RECEIVER_IO,
                             'receiver returned an illegal identity for '
                             'generation %r' % (generation,))

    def _reconcile(self):
        """Drop local obligations the receiver has already published.

        Returns the receiver's current ``{generation: (size, sha256)}`` public
        map. A publication whose receipt was lost is detected here, so its
        generation is never published again and frees its retention slot.
        """
        published = self._receiver_published()
        kept = []
        changed = False
        for record in self._state:
            generation = record['generation']
            if generation in published:
                identity = (record['size'], record['sha256'])
                if published[generation] != identity:
                    # The relay only ever publishes the retained identity; a
                    # mismatch means the durable chain has been tampered with.
                    raise RelayError(LOCAL_IO,
                                     'receiver published a foreign body for '
                                     'generation %d' % generation)
                self._unlink_quiet(
                    os.path.join(self._bodies_dir, record['body']))
                changed = True
            else:
                kept.append(record)
        if changed:
            self._state = kept
            self._write_state()
        return published

    def _ensure_staged(self, record):
        """Make sure the receiver fully holds *record*'s body, unpublish-safe.

        A prior ``stage`` whose receipt was lost but whose object survived is
        detected through ``staged`` and is not staged a second time.
        """
        generation = record['generation']
        identity = (record['size'], record['sha256'])
        staged_identity = self._receiver_staged(generation)
        if staged_identity == identity:
            return
        body_path = os.path.join(self._bodies_dir, record['body'])
        try:
            fd = os.open(body_path, os.O_RDONLY)
        except OSError as error:
            raise RelayError(LOCAL_IO, str(error)) from error
        try:
            def read_at(offset, count):
                return _pread_exact(fd, offset, count)

            try:
                self._receiver.stage(generation, record['size'],
                                     record['sha256'], read_at)
            except OSError as error:
                # The object may already have been fully kept: the next call
                # reconciles through staged() instead of assuming failure.
                raise RelayError(RECEIVER_IO, str(error)) from error
        finally:
            os.close(fd)

    # -- retention ----------------------------------------------------------

    def retain(self, generation, path):
        """Take over one sealed log file and return its ``(size, sha256)``.

        The returned permit allows the caller to recycle the source immediately,
        even before the generation is public. A same-body re-handover returns
        the same permit; a different valid body for a known generation raises
        :data:`CONFLICT` without touching the archived body. Nothing is
        published here.
        """
        self._require_open()
        if isinstance(generation, bool) or not isinstance(generation, int) \
                or not 0 <= generation <= _RELAY_MAX_GENERATION:
            raise ValueError('generation must be an int between 0 and 31')
        path = os.fspath(path)
        if not isinstance(path, str):
            raise ValueError('path must be a path-like object')
        try:
            stat_result = os.stat(path)
        except OSError as error:
            raise RelayError(LOCAL_IO, str(error)) from error
        if not _stat.S_ISREG(stat_result.st_mode):
            raise ValueError('source must be a POSIX regular file')
        if not 1 <= stat_result.st_size <= _RELAY_MAX_BODY:
            raise ValueError('source size must be between 1 byte and 4 MiB')

        # Pass one: validate the sealed-log syntax and learn the identity.
        # No workspace bytes are written until the retention decision is made,
        # so a full two-slot workspace never spills over its byte budget.
        identity = self._inspect_source(path, stat_result)

        # Reconcile lost publication receipts before any slot decision.
        published = self._reconcile()
        staged_identity = self._receiver_staged(generation)
        record = self._record(generation)

        if record is not None:
            if identity != (record['size'], record['sha256']):
                raise RelayError(CONFLICT,
                                 'generation %d was retained with different '
                                 'content' % generation)
            # Idempotent re-handover: same permit, no new slot, no publication.
            self._ensure_staged(record)
            return identity

        if generation in published:
            if published[generation] != identity:
                raise RelayError(CONFLICT,
                                 'generation %d is already published with '
                                 'different content' % generation)
            # Already public and persistent at the receiver: no slot, no body.
            return identity

        if staged_identity is not None and staged_identity != identity:
            # A foreign unpublished object must stay untouched.
            raise RelayError(CONFLICT,
                                 'receiver holds a different staged body for '
                                 'generation %d' % generation)

        if len(self._state) >= _RELAY_MAX_SLOTS:
            raise RelayError(RETENTION_FULL,
                             'both unpublished retention slots are occupied')

        body_name = 'g%d-%s.body' % (generation, identity[1])
        body_path = os.path.join(self._bodies_dir, body_name)
        self._adopt_body(path, stat_result, identity, body_path)
        record = {
            'generation': generation,
            'size': identity[0],
            'sha256': identity[1],
            'body': body_name,
        }
        # The obligation is durable before the receiver is contacted: if the
        # process exits here, reopening still finds the body and the record.
        self._state.append(record)
        self._write_state()
        if staged_identity != identity:
            self._ensure_staged(record)
        return identity

    def _inspect_source(self, path, stat_result):
        """Stream the source once: sealed-log validation plus SHA-256."""
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError as error:
            raise RelayError(LOCAL_IO, str(error)) from error
        hasher = hashlib.sha256()
        try:
            def read_at(offset, count):
                data = _pread_exact(fd, offset, count)
                hasher.update(data)
                return data

            # The sealed-snapshot parser enforces the same UTF-8 grammar, the
            # 4,096-byte line cap, 16,384-byte event cap and 8,192-header cap.
            reader = _SnapshotReader(read_at, stat_result.st_size, ())
            try:
                events, unknown = _scan_snapshot(reader)
            except EvidenceError as error:
                if error.reason == INVALID_LOG:
                    raise RelayError(INVALID_LOG, str(error)) from error
                raise RelayError(LOCAL_IO, str(error)) from error
        except OSError as error:
            raise RelayError(LOCAL_IO, str(error)) from error
        finally:
            os.close(fd)
        if unknown or not events:
            # A half physical line at EOF surfaces as an unknown tail range;
            # an empty file has no complete event.
            raise RelayError(INVALID_LOG,
                             'sealed source is incomplete or has no complete '
                             'event')
        try:
            second = os.stat(path)
        except OSError as error:
            raise RelayError(LOCAL_IO, str(error)) from error
        if (second.st_dev, second.st_ino, second.st_size) != \
                (stat_result.st_dev, stat_result.st_ino, stat_result.st_size):
            raise RelayError(INVALID_LOG, 'source changed during retain')
        return stat_result.st_size, hasher.hexdigest()

    def _adopt_body(self, path, stat_result, identity, body_path):
        """Copy the source into its final body name, re-verifying identity."""
        size, digest = identity
        if self._workspace_used() + size > _RELAY_WORKSPACE_BUDGET:
            raise RelayError(LOCAL_IO, 'workspace byte budget exceeded')
        try:
            source_fd = os.open(path, os.O_RDONLY)
        except OSError as error:
            raise RelayError(LOCAL_IO, str(error)) from error
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=_RELAY_TMP_PREFIX,
                                            dir=self._bodies_dir)
        hasher = hashlib.sha256()
        try:
            position = 0
            while position < size:
                chunk = os.pread(source_fd,
                                 min(_RELAY_READ_CHUNK, size - position),
                                 position)
                if not chunk:
                    raise RelayError(LOCAL_IO,
                                     'source shrank while its body was copied')
                view = memoryview(chunk)
                while view:
                    written = os.write(tmp_fd, view)
                    if written <= 0:
                        raise OSError('short write to relay body file')
                    view = view[written:]
                hasher.update(chunk)
                position += len(chunk)
                if self._workspace_used() > _RELAY_WORKSPACE_BUDGET:
                    raise RelayError(LOCAL_IO,
                                     'workspace byte budget exceeded')
            if hasher.hexdigest() != digest or position != size:
                raise RelayError(INVALID_LOG, 'source changed during retain')
            os.fsync(tmp_fd)
        except RelayError:
            self._unlink_quiet(tmp_path)
            raise
        except OSError as error:
            self._unlink_quiet(tmp_path)
            raise RelayError(LOCAL_IO, str(error)) from error
        finally:
            os.close(tmp_fd)
            os.close(source_fd)
        try:
            second = os.stat(path)
            if (second.st_dev, second.st_ino, second.st_size) != \
                    (stat_result.st_dev, stat_result.st_ino,
                     stat_result.st_size):
                raise RelayError(INVALID_LOG, 'source changed during retain')
            os.replace(tmp_path, body_path)
            _fsync_dir(self._bodies_dir)
        except RelayError:
            self._unlink_quiet(tmp_path)
            raise
        except OSError as error:
            self._unlink_quiet(tmp_path)
            raise RelayError(LOCAL_IO, str(error)) from error

    # -- publication --------------------------------------------------------

    def flush(self):
        """Publish the longest retained consecutive prefix, ascending.

        Returns every generation currently visible at the receiver as an
        ascending tuple. A missing next generation stops publication while
        later generations stay hidden; a receiver failure raises
        :data:`RECEIVER_IO` without withdrawing anything already public and
        without retrying a publication whose receipt was lost.
        """
        self._require_open()
        published = self._reconcile()
        retained = {record['generation']: record for record in self._state}

        generation = 0
        while generation in published:
            generation += 1

        while generation in retained:
            record = retained[generation]
            # Evidence that the exact retained body is fully held before any
            # publication; a foreign staged object alone never qualifies.
            self._ensure_staged(record)
            try:
                self._receiver.publish(generation, record['size'],
                                       record['sha256'])
            except OSError as error:
                # It may already be public with the receipt lost; the next
                # flush reconciles through published() instead of republishing.
                raise RelayError(RECEIVER_IO, str(error)) from error
            published[generation] = (record['size'], record['sha256'])
            self._unlink_quiet(
                os.path.join(self._bodies_dir, record['body']))
            self._state = [item for item in self._state
                           if item['generation'] != generation]
            self._write_state()
            generation += 1
            while generation in published:
                generation += 1

        return tuple(sorted(published))


def _pread_exact(fd, offset, count):
    """Read exactly *count* bytes at *offset*; receiver read_at contract."""
    if not 1 <= count <= _RELAY_READ_CHUNK:
        raise RelayError(LOCAL_IO, 'read count outside 1..65536')
    chunks = []
    remaining = count
    position = offset
    while remaining:
        chunk = os.pread(fd, remaining, position)
        if not chunk:
            raise EvidenceError(READ_FAILED, 'short pread from relay body')
        chunks.append(chunk)
        remaining -= len(chunk)
        position += len(chunk)
    return b''.join(chunks)


def _hash_file(path):
    hasher = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY)
    total = 0
    try:
        while True:
            chunk = os.read(fd, _RELAY_READ_CHUNK)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    return total, hasher.hexdigest()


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


# ---------------------------------------------------------------------------
# Sealed, immutable snapshot forensics: coverage checks and evidence export
# ---------------------------------------------------------------------------

class EvidenceError(Exception):
    """Rejection raised by :func:`scan_coverage` and :func:`export_evidence`.

    The machine-readable cause is available on the :attr:`reason` attribute.
    """

    def __init__(self, reason, message=None):
        super().__init__(message or reason)
        self.reason = reason


INVALID_LOG = 'invalid_log'
WRITE_FAILED = 'write_failed'

# Reasons shared with the rotation lane.
# READ_FAILED = 'read_failed' is already defined above.

_SNAPSHOT_MAX_SIZE = 64 * 1024 * 1024
_SNAPSHOT_MAX_DAMAGED = 256
_SNAPSHOT_MAX_READ = 65536
_SNAPSHOT_MAX_LINE = 4096
_SNAPSHOT_MAX_EVENT = 16384
_SNAPSHOT_MAX_HEADERS = 8192
_EXPORT_MAX_IDS = 4
_EXPORT_MAX_BYTES = 1024 * 1024
_INCIDENT_ID_RE = re.compile(r'^[A-Za-z0-9_-]{1,32}\Z')

# Status values returned for each requested incident id.
INCIDENT_MISSING = 'missing'
INCIDENT_OPEN = 'open'
INCIDENT_INTERRUPTED = 'interrupted'
INCIDENT_CLOSED = 'closed'

# Top-level export statuses.
EVIDENCE_WRITTEN = 'written'
EVIDENCE_INCOMPLETE = 'evidence_incomplete'
EVIDENCE_OVER_BUDGET = 'over_budget'

# readline outcome: a complete physical line, an EOF half line, or the end
# of a readable run where the next source byte belongs to a damaged interval.
_LINE_FULL = 0
_LINE_EOF = 1
_LINE_GAP = 2


def _validate_damaged(damaged, size):
    """Validate the caller-supplied damaged intervals against *size*."""
    if not isinstance(damaged, (tuple, list)):
        raise ValueError('damaged must be a tuple or list of intervals')
    if len(damaged) > _SNAPSHOT_MAX_DAMAGED:
        raise ValueError('at most 256 damaged intervals are supported')
    previous_end = 0
    normalized = []
    for index, interval in enumerate(damaged):
        if not isinstance(interval, (tuple, list)) or len(interval) != 2:
            raise ValueError('each damaged interval must be a (start, end) pair')
        start, end = interval
        if isinstance(start, bool) or isinstance(end, bool):
            raise ValueError('damaged interval bounds must be ints')
        if not isinstance(start, int) or not isinstance(end, int):
            raise ValueError('damaged interval bounds must be ints')
        if start < 0 or end <= start or end > size:
            raise ValueError('damaged interval %r is outside the source'
                             % (interval,))
        if index > 0 and start < previous_end:
            raise ValueError('damaged intervals must be sorted and non-overlapping')
        normalized.append((start, end))
        previous_end = end
    return normalized


def _merge_ranges(ranges):
    """Merge overlapping or adjacent ``(start, end)`` ranges, sorted by start."""
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return [tuple(span) for span in merged]


class _SnapshotReader:
    """Streaming reader over an immutable snapshot that never serves damaged bytes.

    Reads are bounded to 64 KiB, each trustworthy source byte is requested at
    most once, and the caller is told when a readable run ends at a damaged
    boundary instead of at a newline.
    """

    def __init__(self, read_at, size, damaged):
        self._read_at = read_at
        self.size = size
        self.damaged = damaged
        self._cursor = 0          # next source byte not yet handed to the parser
        self._buf = b''
        self._buf_pos = 0        # read cursor inside _buf
        self._damage_index = 0
        self._pending_damage = None   # (start, end) ending the current run
        self.bytes_requested = 0

    def current_offset(self):
        """Source offset of the next byte handed to the parser."""
        return self._cursor - (len(self._buf) - self._buf_pos)

    def _fill(self):
        """Refill the buffer within the current readable run.

        Returns ``True`` when at least one new byte is available, ``False`` at
        the end of the run -- either the lossless EOF or the start of a
        damaged interval. The damaged bytes are never requested; the caller
        crosses them explicitly with :meth:`next_run`.
        """
        if self._buf_pos:
            self._buf = self._buf[self._buf_pos:]
            self._buf_pos = 0
        while not self._buf:
            if self._cursor >= self.size:
                return False
            index = self._damage_index
            if index < len(self.damaged) and self.damaged[index][0] <= self._cursor:
                # The run ends at the damaged boundary; remember the interval
                # so next_run can cross exactly it.
                self._pending_damage = self.damaged[index]
                return False
            limit = min(_SNAPSHOT_MAX_READ, self.size - self._cursor)
            if index < len(self.damaged):
                limit = min(limit, self.damaged[index][0] - self._cursor)
            if limit <= 0:
                continue
            try:
                chunk = self._read_at(self._cursor, limit)
            except EvidenceError:
                raise
            except OSError as error:
                raise EvidenceError(READ_FAILED, str(error)) from error
            # The contract requires exactly the requested length; a short read
            # is a failed read, never a silent EOF.
            if not isinstance(chunk, bytes) or len(chunk) != limit:
                raise EvidenceError(READ_FAILED,
                                    'read_at returned an invalid response')
            self.bytes_requested += len(chunk)
            self._cursor += len(chunk)
            self._buf = chunk
        return True

    def readline(self):
        """Return ``(outcome, raw)`` for one physical line or run fragment.

        ``raw`` keeps its trailing newline for complete lines; EOF half lines
        and fragments ending at a damage boundary omit one. A run that ends
        exactly on a damaged boundary is reported once as an empty GAP signal
        so the damaged bytes still enter the unknown region.
        """
        if self._buf_pos >= len(self._buf):
            if not self._fill():
                if self._pending_damage is not None:
                    return _LINE_GAP, b''
                return _LINE_EOF, b''
        newline = self._buf.find(b'\n', self._buf_pos)
        if newline >= 0:
            end = newline + 1
            raw = self._buf[self._buf_pos:end]
            self._buf_pos = end
            return _LINE_FULL, raw
        raw = self._buf[self._buf_pos:]
        self._buf_pos = len(self._buf)
        more = self._fill()
        if not more:
            # No further readable byte in this run: lossless EOF ends the
            # snapshot, otherwise the run is cut by a damaged interval.
            if self._pending_damage is None and self._cursor >= self.size:
                return _LINE_EOF, raw
            return _LINE_GAP, raw
        # A refill always replaces an exhausted buffer, so keep collecting.
        outcome, tail = self.readline()
        return outcome, raw + tail

    def next_run(self):
        """Cross the damaged interval that ended the current run.

        Returns every damaged interval crossed in this step (adjacent
        intervals with no trusted byte in between are crossed together).
        """
        crossed = []
        if self._pending_damage is not None:
            damage_start, damage_end = self._pending_damage
            crossed.append((damage_start, damage_end))
            self._cursor = damage_end
            self._damage_index += 1
            # Adjacent damaged intervals with no trusted byte in between are
            # crossed in the same step, matching the merge semantics.
            while (self._damage_index < len(self.damaged)
                   and self.damaged[self._damage_index][0] <= damage_end):
                damage_end = self.damaged[self._damage_index][1]
                self._cursor = damage_end
                crossed.append(self.damaged[self._damage_index])
                self._damage_index += 1
            self._pending_damage = None
        self._buf = b''
        self._buf_pos = 0
        return tuple(crossed)


def _scan_snapshot(reader):
    """Parse the trustworthy runs of a snapshot into events and unknown bytes.

    Returns ``(events, unknown)`` where each event is
    ``(start, end, level, content)`` and unknown ranges are merged
    ``(start, end)`` tuples. Raises :class:`EvidenceError` with reason
    ``invalid_log`` on any malformed trustworthy complete line or limit breach.
    """
    unknown_ranges = []
    events = []
    header_count = 0

    # Parser state.
    # ``resyncing`` is True at the source start and after every damaged run;
    # it clears on the first trustworthy header. While set, complete lines are
    # only inspected for a header and otherwise stay unknown.
    # ``resync_from_damage`` distinguishes damage resync (debris is unknown)
    # from the source start, where an orphan continuation is an invalid line.
    resyncing = True
    resync_from_damage = False
    pending_start = 0
    pending_level = None
    pending_content = None
    pending_bytes = 0
    last_line_end = 0          # source offset just past the last complete line

    def mark_unknown(start, end):
        if end > start:
            unknown_ranges.append((start, end))

    def commit_pending(end):
        nonlocal pending_level
        if pending_level is not None:
            events.append((pending_start, end, pending_level,
                           pending_content))
            pending_level = None

    while True:
        outcome, raw = reader.readline()
        if outcome == _LINE_EOF and not raw:
            break
        line_end = reader.current_offset()
        line_start = line_end - len(raw)

        if outcome != _LINE_FULL:
            if outcome == _LINE_GAP and not raw:
                # The run ended exactly on a damaged boundary at a complete
                # line boundary. Any pending event reached its complete-line
                # end (the resync header case included) and stays trustworthy.
                commit_pending(last_line_end)
                for damage_start, damage_end in reader.next_run():
                    mark_unknown(damage_start, damage_end)
                resyncing = True
                resync_from_damage = True
                continue
            # Half line at lossless EOF, or a non-empty fragment cut by a
            # damaged run.
            fragment_starts_event = (
                outcome == _LINE_GAP and pending_level is not None
                and line_start >= last_line_end
                and not raw[:1].isspace()
            )
            if fragment_starts_event:
                # The damaged fragment begins a new physical header line on a
                # fresh line, so the pending event already reached its
                # complete-line end and stays trustworthy; only the fragment
                # and the damaged bytes are unknown.
                commit_pending(last_line_end)
                mark_unknown(line_start, line_end)
            elif pending_level is not None:
                # A half line at EOF, or damage inside the open event (a cut
                # continuation or the event's own header line): the whole
                # event is unknown from its very first byte.
                mark_unknown(pending_start, line_end)
                pending_level = None
            else:
                mark_unknown(line_start, line_end)
            if outcome == _LINE_GAP:
                # The damaged bytes themselves and everything up to the next
                # trustworthy header belong to the unknown region.
                for damage_start, damage_end in reader.next_run():
                    mark_unknown(damage_start, damage_end)
                resyncing = True
                resync_from_damage = True
            continue

        last_line_end = line_end

        # The 4,096-byte cap applies to complete physical lines everywhere;
        # fragments cut by damage or by EOF are exempt by contract.
        if len(raw) > _SNAPSHOT_MAX_LINE:
            raise EvidenceError(INVALID_LOG, 'physical line exceeds 4096 bytes')

        try:
            text = raw[:-1].decode('utf-8')
        except UnicodeError:
            if resyncing and resync_from_damage:
                # A header cannot be recovered from this debris line; its
                # bytes stay unknown rather than poisoning the whole scan.
                mark_unknown(line_start, line_end)
                continue
            raise EvidenceError(INVALID_LOG,
                                'invalid UTF-8 in trusted line')
        level, sep, content = text.partition('\t')
        is_header = bool(sep) and level in _LEVELS

        if is_header:
            # A new header always ends the previous event at the complete
            # line boundary. Damage that cut an event open already discarded
            # it and cleared the pending state, so anything still pending is
            # trustworthy.
            commit_pending(line_start)
            header_count += 1
            if header_count > _SNAPSHOT_MAX_HEADERS:
                raise EvidenceError(INVALID_LOG,
                                    'trusted event header limit reached')
            pending_start = line_start
            pending_level = level
            pending_content = content
            pending_bytes = len(raw)
            resyncing = False
            resync_from_damage = False
            continue

        is_continuation = text.startswith((' ', '\t'))
        if resyncing:
            if not resync_from_damage:
                # An orphan continuation (or any non-header) at the source
                # start of a trustworthy region is an illegal line.
                raise EvidenceError(INVALID_LOG,
                                    'continuation without an event or invalid header')
            mark_unknown(line_start, line_end)
            continue
        if is_continuation and pending_level is not None:
            if pending_bytes + len(raw) > _SNAPSHOT_MAX_EVENT:
                raise EvidenceError(INVALID_LOG,
                                    'trusted event exceeds 16384 bytes')
            pending_bytes += len(raw)
            continue
        # An unparseable complete line inside a trusted region.
        raise EvidenceError(INVALID_LOG,
                            'continuation without an event or invalid header')

    # A lossless EOF on a complete-line boundary commits the tail event at the
    # last complete line; any trailing half line was already marked unknown.
    commit_pending(last_line_end)

    return events, tuple(_merge_ranges(unknown_ranges))


def scan_coverage(read_at, *, size, damaged):
    """Return the merged unknown byte ranges of a sealed, damaged snapshot.

    The result is a tuple of ``(start, end)`` ranges, half-open and sorted by
    source offset. Trustworthy multiline events are parsed with the same
    UTF-8, level-header and indented-continuation rules as :class:`Collector`.
    Bytes inside *damaged* are never requested from *read_at*.
    """
    if not callable(read_at):
        raise ValueError('read_at must be callable')
    if isinstance(size, bool) or not isinstance(size, int):
        raise ValueError('size must be an int')
    if not 0 <= size <= _SNAPSHOT_MAX_SIZE:
        raise ValueError('size must be between 0 and 64 MiB')
    damaged = _validate_damaged(damaged, size)
    reader = _SnapshotReader(read_at, size, damaged)
    _events, unknown = _scan_snapshot(reader)
    return unknown


def _validate_incident_ids(incident_ids):
    if not isinstance(incident_ids, (tuple, list)):
        raise ValueError('incident_ids must be a tuple or list')
    if not 1 <= len(incident_ids) <= _EXPORT_MAX_IDS:
        raise ValueError('between 1 and 4 incident ids are required')
    normalized = []
    seen = set()
    for incident_id in incident_ids:
        if not isinstance(incident_id, str):
            raise ValueError('incident ids must be strings')
        if not _INCIDENT_ID_RE.match(incident_id):
            raise ValueError('invalid incident id: %r' % incident_id)
        if incident_id in seen:
            raise ValueError('incident ids must be unique')
        seen.add(incident_id)
        normalized.append(incident_id)
    return normalized


def _classify_incidents(events, unknown, incident_ids):
    """Walk events and unknown ranges to classify each requested id.

    Events and unknown ranges are disjoint and both ordered by offset. An
    unknown range interrupts every disposition still open when it is reached.
    """
    state = {
        incident_id: {'status': INCIDENT_MISSING, 'begin': None, 'end': None}
        for incident_id in incident_ids
    }
    unknown_index = 0

    for start, end, level, content in events:
        # Consume every unknown range lying wholly before this event. A range
        # that reaches this event cannot overlap it (events are built only from
        # trustworthy bytes), so it ends exactly at the event start; any
        # disposition still open when that range was reached is interrupted.
        while (unknown_index < len(unknown)
               and unknown[unknown_index][1] <= start):
            for record in state.values():
                if record['status'] == INCIDENT_OPEN:
                    record['status'] = INCIDENT_INTERRUPTED
            unknown_index += 1
        if level not in ('ERROR', 'INFO'):
            continue
        verb, sep, incident_id = content.partition(' ')
        if not sep or ' ' in incident_id or incident_id not in state:
            continue
        expected_verb = 'BEGIN' if level == 'ERROR' else 'END'
        if verb != expected_verb:
            continue
        record = state[incident_id]
        if expected_verb == 'BEGIN':
            # A fresh BEGIN replaces every earlier disposition, including a
            # completed one.
            record['status'] = INCIDENT_OPEN
            record['begin'] = start
            record['end'] = None
        elif record['status'] == INCIDENT_OPEN:
            # The first matching END after a fresh BEGIN closes it; orphan
            # ENDs (missing or interrupted dispositions) are ignored.
            record['status'] = INCIDENT_CLOSED
            record['end'] = end

    # Unknown ranges after the final event interrupt dispositions that are
    # still open; an open disposition reaching a clean, complete-line EOF
    # remains 'open'.
    while unknown_index < len(unknown):
        for record in state.values():
            if record['status'] == INCIDENT_OPEN:
                record['status'] = INCIDENT_INTERRUPTED
        unknown_index += 1
    return state


def _read_span(read_at, start, end):
    """Read one fully trustworthy span; callers guarantee it avoids damage."""
    pieces = []
    position = start
    while position < end:
        limit = min(_SNAPSHOT_MAX_READ, end - position)
        try:
            chunk = read_at(position, limit)
        except OSError as error:
            raise EvidenceError(READ_FAILED, str(error)) from error
        if not isinstance(chunk, bytes) or len(chunk) != limit:
            raise EvidenceError(READ_FAILED, 'read_at returned an invalid response')
        pieces.append(chunk)
        position += len(chunk)
    return b''.join(pieces)


def export_evidence(read_at, destination, *, size, damaged, incident_ids,
                    max_bytes):
    """Export raw evidence bytes for the latest disposition of each incident.

    All requested ids must reach the ``closed`` state and the merged span
    union must fit *max_bytes*; otherwise the destination is left untouched
    and the status explains why. On success the destination is replaced
    atomically with the concatenated source bytes.
    """
    if not callable(read_at):
        raise ValueError('read_at must be callable')
    destination = os.fspath(destination)
    if not isinstance(destination, str):
        raise ValueError('destination must be a path-like object')
    if isinstance(size, bool) or not isinstance(size, int):
        raise ValueError('size must be an int')
    if not 0 <= size <= _SNAPSHOT_MAX_SIZE:
        raise ValueError('size must be between 0 and 64 MiB')
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise ValueError('max_bytes must be an int')
    if not 1 <= max_bytes <= _EXPORT_MAX_BYTES:
        raise ValueError('max_bytes must be between 1 and 1048576')
    damaged = _validate_damaged(damaged, size)
    incident_ids = _validate_incident_ids(incident_ids)

    reader = _SnapshotReader(read_at, size, damaged)
    events, unknown = _scan_snapshot(reader)
    state = _classify_incidents(events, unknown, incident_ids)
    incidents = {incident_id: record['status']
                 for incident_id, record in state.items()}

    incomplete = any(status != INCIDENT_CLOSED
                     for status in incidents.values())
    if incomplete:
        return {
            'status': EVIDENCE_INCOMPLETE,
            'incidents': incidents,
            'unknown': unknown,
            'spans': (),
            'size': 0,
        }

    spans = _merge_ranges([(record['begin'], record['end'])
                           for record in state.values()])
    total = sum(end - start for start, end in spans)
    if total > max_bytes:
        return {
            'status': EVIDENCE_OVER_BUDGET,
            'incidents': incidents,
            'unknown': unknown,
            'spans': tuple(spans),
            'size': total,
        }

    destination_dir = os.path.dirname(destination) or '.'
    tmp_fd = None
    tmp_path = None
    try:
        try:
            tmp_fd, tmp_path = tempfile.mkstemp(prefix='.evidence-',
                                                dir=destination_dir)
        except OSError as error:
            raise EvidenceError(WRITE_FAILED, str(error)) from error
        written = 0
        for start, end in spans:
            data = _read_span(read_at, start, end)
            try:
                view = memoryview(data)
                while view:
                    count = os.write(tmp_fd, view)
                    if count <= 0:
                        raise OSError('short write to evidence staging file')
                    view = view[count:]
            except OSError as error:
                raise EvidenceError(WRITE_FAILED, str(error)) from error
            written += len(data)
        if written != total or written > max_bytes:
            raise EvidenceError(WRITE_FAILED,
                                'evidence staging size mismatch')
        try:
            os.fsync(tmp_fd)
        except OSError as error:
            raise EvidenceError(WRITE_FAILED, str(error)) from error
        try:
            os.close(tmp_fd)
        except OSError as error:
            raise EvidenceError(WRITE_FAILED, str(error)) from error
        tmp_fd = None
        try:
            os.replace(tmp_path, destination)
        except OSError as error:
            raise EvidenceError(WRITE_FAILED, str(error)) from error
        tmp_path = None
    finally:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            except OSError:
                pass

    return {
        'status': EVIDENCE_WRITTEN,
        'incidents': incidents,
        'unknown': unknown,
        'spans': tuple(spans),
        'size': total,
    }


# ---------------------------------------------------------------------------
# Sealed archive replica: verified fallback reads and interruptible repair
# ---------------------------------------------------------------------------

BLOCK_UNAVAILABLE = 'block_unavailable'
LOCAL_IO = 'local_io'

_REPLICA_MAX_SIZE = 64 * 1024 * 1024
_REPLICA_BLOCK_SIZES = frozenset((4096, 8192, 16384, 32768, 65536))
_REPLICA_MAX_READ = 65536
_REPLICA_MAX_REPAIR_BLOCKS = 64
_REPLICA_META = 'meta.json'
_REPLICA_LOCK = 'lock'
_REPLICA_REPAIRS = 'repairs'
_REPLICA_STAGING = 'staging'
_REPLICA_PENDING = 'pending.json'
_REPLICA_COMMIT = 'commit.json'
_REPLICA_WORK_FILES = frozenset((
    _REPLICA_META, _REPLICA_LOCK, _REPLICA_REPAIRS,
    _REPLICA_STAGING, _REPLICA_PENDING, _REPLICA_COMMIT,
))
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z')


class ReplicaError(OSError):
    """Named rejection raised by :class:`ArchiveReplica`.

    ``reason`` is :data:`BLOCK_UNAVAILABLE` when no valid backup block could
    be obtained (``block`` then names the failing block number), or
    :data:`LOCAL_IO` for a failure touching the local archive or the
    workspace.
    """

    def __init__(self, reason, message=None, *, block=None):
        super().__init__(message or reason)
        self.reason = reason
        self.block = block


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class ArchiveReplica:
    """Local copy of a sealed archive with a verified read-only backup.

    Every byte is addressed in zero-based blocks whose SHA-256 digests were
    captured at sealing time. A read verifies every whole block it touches:
    the local copy wins when its digest matches, otherwise the backup is
    asked for the full block and its bytes are verified against the same
    digest before use. Fallback reads never change the committed local
    coverage; :meth:`repair` commits verified backup blocks into the
    exclusive *workspace* so they survive disconnecting the backup and even
    a process exit between staging and commit.
    """

    def __init__(self, local_path, *, workspace, size, block_size, digests,
                 read_backup=None):
        if isinstance(size, bool) or not isinstance(size, int):
            raise ValueError('size must be an int')
        if not 1 <= size <= _REPLICA_MAX_SIZE:
            raise ValueError('size must be between 1 and 64 MiB')
        if (isinstance(block_size, bool)
                or not isinstance(block_size, int)
                or block_size not in _REPLICA_BLOCK_SIZES):
            raise ValueError('block_size must be 4, 8, 16, 32 or 64 KiB')
        if not isinstance(digests, (tuple, list)):
            raise ValueError('digests must be a tuple or list of hex strings')
        block_count = (size + block_size - 1) // block_size
        if len(digests) != block_count:
            raise ValueError('digest count must equal the block count')
        digest_tuple = tuple(digests)
        for digest in digest_tuple:
            if not isinstance(digest, str) or not _HEX64_RE.match(digest):
                raise ValueError('each digest must be a 64-char lowercase '
                                 'hex SHA-256 string')
        if read_backup is not None and not callable(read_backup):
            raise ValueError('read_backup must be callable or None')
        local_path = os.fspath(local_path)
        if not isinstance(local_path, str):
            raise ValueError('local_path must be a path-like object')
        workspace = os.fspath(workspace)
        if not isinstance(workspace, str):
            raise ValueError('workspace must be a path-like object')
        if not os.path.isdir(workspace):
            raise ValueError('workspace must be an existing directory')
        try:
            st = os.stat(local_path)
        except OSError as error:
            raise ReplicaError(LOCAL_IO, str(error)) from error
        if not _stat.S_ISREG(st.st_mode):
            raise ValueError('local archive must be a POSIX regular file')
        if st.st_size != size:
            raise ValueError('local archive size does not match size')

        self._local_path = local_path
        self._workspace = workspace
        self._size = size
        self._block_size = block_size
        self._block_count = block_count
        self._digests = digest_tuple
        self._read_backup = read_backup
        self._repairs_dir = os.path.join(workspace, _REPLICA_REPAIRS)
        self._staging_dir = os.path.join(workspace, _REPLICA_STAGING)
        self._pending_path = os.path.join(workspace, _REPLICA_PENDING)
        self._commit_path = os.path.join(workspace, _REPLICA_COMMIT)
        self._meta_path = os.path.join(workspace, _REPLICA_META)
        self._lock_path = os.path.join(workspace, _REPLICA_LOCK)
        self._closed = False
        self._busy = False
        self._lock_fd = None
        self._local_fd = None

        try:
            # An exclusive lock enforces the single-live-instance contract.
            self._lock_fd = os.open(self._lock_path,
                                    os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RuntimeError('another ArchiveReplica instance is open '
                                   'on this workspace') from error

            entries = set(os.listdir(workspace))
            entries.discard(_REPLICA_LOCK)
            # A hard exit between a temp file's close and its atomic replace
            # can leave our own write residue behind.
            for name in list(entries):
                if name.endswith('.tmp'):
                    try:
                        os.unlink(os.path.join(workspace, name))
                    except FileNotFoundError:
                        pass
                    entries.discard(name)
            if not entries:
                os.mkdir(self._repairs_dir)
                os.mkdir(self._staging_dir)
                _fsync_dir(workspace)
                self._write_meta()
            else:
                unknown = entries.difference(_REPLICA_WORK_FILES)
                if unknown:
                    raise ValueError('workspace contains foreign files: %r'
                                     % sorted(unknown))
                if not os.path.isdir(self._repairs_dir) or \
                        not os.path.isdir(self._staging_dir):
                    raise ValueError('workspace layout is not an archive '
                                     'replica workspace')
                self._recover()
                self._check_meta()

            self._local_fd = os.open(local_path, os.O_RDONLY)
        except ReplicaError:
            self._release_lock()
            raise
        except ValueError:
            self._release_lock()
            raise
        except OSError as error:
            self._release_lock()
            raise ReplicaError(LOCAL_IO, str(error)) from error

    # -- context management ------------------------------------------------

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.close()

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._local_fd is not None:
            try:
                os.close(self._local_fd)
            except OSError:
                pass
            self._local_fd = None
        self._release_lock()

    def _release_lock(self):
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None

    def _require_open(self):
        if self._closed:
            raise RuntimeError('ArchiveReplica is closed')
        if self._busy:
            raise RuntimeError('re-entrant use of ArchiveReplica is not '
                               'allowed')

    # -- workspace metadata and crash recovery -----------------------------

    def _digest_hash(self):
        digest = hashlib.sha256()
        for value in self._digests:
            digest.update(value.encode('ascii'))
            digest.update(b'\n')
        return digest.hexdigest()

    def _meta_payload(self):
        return {
            'local_path': self._local_path,
            'size': self._size,
            'block_size': self._block_size,
            'block_count': self._block_count,
            'digest_hash': self._digest_hash(),
        }

    def _write_meta(self):
        tmp_path = self._meta_path + '.tmp'
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(self._meta_payload(),
                                    sort_keys=True).encode('utf-8'))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self._meta_path)
        _fsync_dir(self._workspace)

    def _check_meta(self):
        try:
            with open(self._meta_path, 'r', encoding='utf-8') as handle:
                payload = json.load(handle)
        except (OSError, ValueError) as error:
            raise ReplicaError(LOCAL_IO,
                               'workspace metadata is unreadable: %s' % error) \
                from error
        if payload != self._meta_payload():
            raise ValueError('workspace was sealed for a different archive')

    def _recover(self):
        """Roll back or finish a batch left by an interrupted process.

        Recovery uses only the local file and workspace; the backup is never
        contacted. The two crash windows are told apart by two durable
        markers: ``pending.json`` appears once the whole batch is staged and
        synced (before the commit hook), ``commit.json`` appears only after
        the hook succeeds and immediately before the renames that publish the
        batch. A staged batch without the commit marker therefore represents
        a pre-hook interruption and is rolled back; a batch carrying the
        marker is finished, even if some renames already happened.
        """
        pending_blocks = self._read_batch_record(self._pending_path)
        commit_blocks = self._read_batch_record(self._commit_path)

        staged = set()
        if os.path.isdir(self._staging_dir):
            try:
                for name in os.listdir(self._staging_dir):
                    if not name.isdigit():
                        raise ReplicaError(
                            LOCAL_IO, 'foreign staging file: %s' % name)
                    staged.add(int(name))
            except OSError as error:
                raise ReplicaError(LOCAL_IO, str(error)) from error

        if commit_blocks is not None:
            # Commit intent was published: every block must be recoverable
            # either still staged or already renamed into repairs/.
            missing = [block for block in commit_blocks
                       if block not in staged
                       and not os.path.exists(self._repair_path(block))]
            if missing:
                raise ReplicaError(
                    LOCAL_IO,
                    'committed batch blocks are missing after interruption: '
                    '%r' % missing)
            for block in commit_blocks:
                if block in staged:
                    os.replace(os.path.join(self._staging_dir, str(block)),
                               self._repair_path(block))
            _fsync_dir(self._repairs_dir)
            self._clear_staging()
            self._unlink_quiet(self._pending_path)
            _fsync_dir(self._workspace)
            self._unlink_quiet(self._commit_path)
            _fsync_dir(self._workspace)
            return

        # No commit marker: the batch never passed its hook, so restore the
        # pre-batch local coverage using only local/workspace state.
        self._discard_batch(pending_blocks or sorted(staged))

    @staticmethod
    def _unlink_quiet(path):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    def _read_batch_record(self, path):
        if not os.path.exists(path):
            return None
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                payload = json.load(handle)
            blocks = payload.get('blocks')
        except (OSError, ValueError) as error:
            raise ReplicaError(LOCAL_IO,
                               'batch record %s is unreadable: %s'
                               % (path, error)) from error
        if (not isinstance(blocks, list) or not blocks
                or any(isinstance(b, bool) or not isinstance(b, int)
                       for b in blocks)
                or len(set(blocks)) != len(blocks)):
            raise ReplicaError(LOCAL_IO, 'batch record %s is corrupt' % path)
        return tuple(blocks)

    def _clear_staging(self):
        for name in os.listdir(self._staging_dir):
            os.unlink(os.path.join(self._staging_dir, name))
        _fsync_dir(self._staging_dir)

    def _repair_path(self, block):
        return os.path.join(self._repairs_dir, str(block))

    # -- verified block access ---------------------------------------------

    def _block_length(self, block):
        start = block * self._block_size
        return min(self._block_size, self._size - start)

    def _read_exact(self, fd, length, offset):
        chunks = []
        remaining = length
        position = offset
        while remaining > 0:
            chunk = os.pread(fd, remaining, position)
            if not chunk:
                raise ReplicaError(LOCAL_IO,
                                   'local data ended before the expected length')
            chunks.append(chunk)
            remaining -= len(chunk)
            position += len(chunk)
        return b''.join(chunks)

    def _matches(self, block, data):
        return hashlib.sha256(data).hexdigest() == self._digests[block]

    def _read_local_block(self, block):
        start = block * self._block_size
        return self._read_exact(self._local_fd, self._block_length(block),
                                start)

    def _read_repair_block(self, block):
        path = self._repair_path(block)
        try:
            fd = os.open(path, os.O_RDONLY)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise ReplicaError(LOCAL_IO, str(error)) from error
        try:
            length = self._block_length(block)
            data = self._read_exact(fd, length, 0)
            # A repair file must hold exactly the block; trailing bytes would
            # mean the workspace itself is corrupt.
            if os.pread(fd, 1, length):
                raise ReplicaError(LOCAL_IO,
                                   'repair file for block %d has trailing '
                                   'bytes' % block)
        finally:
            os.close(fd)
        if not self._matches(block, data):
            raise ReplicaError(LOCAL_IO,
                               'committed repair for block %d is corrupt'
                               % block)
        return data

    def _backup_block(self, block):
        """Fetch and verify one whole block from the backup callback."""
        if self._read_backup is None:
            raise ReplicaError(BLOCK_UNAVAILABLE,
                               'no read_backup callback is configured',
                               block=block)
        length = self._block_length(block)
        try:
            data = self._read_backup(block * self._block_size, length)
        except ReplicaError:
            raise
        except OSError as error:
            raise ReplicaError(BLOCK_UNAVAILABLE, str(error),
                               block=block) from error
        if not isinstance(data, bytes) or len(data) != length \
                or not self._matches(block, data):
            raise ReplicaError(BLOCK_UNAVAILABLE,
                               'backup block %d failed verification' % block,
                               block=block)
        return data

    def _effective_block(self, block):
        """Return verified bytes for *block* from the committed local coverage.

        A committed workspace repair wins over the local archive; otherwise
        the archive block itself must match the sealing digest.
        """
        repaired = self._read_repair_block(block)
        if repaired is not None:
            return repaired
        data = self._read_local_block(block)
        if not self._matches(block, data):
            return None
        return data

    # -- public reads -------------------------------------------------------

    def read_at(self, offset, count):
        """Return exactly *count* original archive bytes at *offset*.

        Every whole block intersected by the request is verified first. A
        local mismatch makes one whole-block backup request; if the backup
        cannot supply a verified block the entire read is rejected with
        :class:`ReplicaError` rather than returning a partial result.
        """
        self._require_open()
        if isinstance(offset, bool) or not isinstance(offset, int) \
                or offset < 0:
            raise ValueError('offset must be a non-negative int')
        if isinstance(count, bool) or not isinstance(count, int) \
                or not 1 <= count <= _REPLICA_MAX_READ:
            raise ValueError('count must be between 1 and 65536')
        if offset + count > self._size:
            raise ValueError('read reaches past the archive')

        first = offset // self._block_size
        last = (offset + count - 1) // self._block_size
        pieces = []
        try:
            for block in range(first, last + 1):
                data = self._effective_block(block)
                if data is None:
                    # One whole-block backup request, verified against the
                    # sealing digest before any of its bytes are used.
                    data = self._backup_block(block)
                block_start = block * self._block_size
                piece_start = max(offset, block_start) - block_start
                piece_end = min(offset + count,
                                block_start + len(data)) - block_start
                pieces.append(data[piece_start:piece_end])
        except ReplicaError:
            raise
        except OSError as error:
            raise ReplicaError(LOCAL_IO, str(error)) from error
        result = b''.join(pieces)
        if len(result) != count:
            raise ReplicaError(LOCAL_IO, 'short assembled read')
        return result

    def local_damage(self):
        """Return merged half-open byte ranges of damaged local blocks.

        The verdict uses only the local archive plus committed workspace
        repairs; the backup is never contacted, so the result describes what
        remains unreadable after the backup is disconnected.
        """
        self._require_open()
        ranges = []
        try:
            for block in range(self._block_count):
                if self._effective_block(block) is None:
                    start = block * self._block_size
                    ranges.append((start,
                                   min(start + self._block_size, self._size)))
        except ReplicaError:
            raise
        except OSError as error:
            raise ReplicaError(LOCAL_IO, str(error)) from error
        return tuple(_merge_ranges(ranges))

    # -- repair -------------------------------------------------------------

    def repair(self, blocks, *, before_commit=None):
        """Commit verified backup blocks for the locally damaged *blocks*.

        Healthy blocks are skipped without contacting the backup. Damaged
        blocks are requested whole and in ascending order, each at most once,
        and every backup block is re-verified against the sealing digest.
        The batch commits atomically: if any block is unavailable nothing in
        the batch becomes visible, while earlier committed batches stay
        intact. Returns the ascending tuple of block numbers actually
        repaired.
        """
        self._require_open()
        if before_commit is not None and not callable(before_commit):
            raise ValueError('before_commit must be callable or None')
        if not isinstance(blocks, (tuple, list)):
            raise ValueError('blocks must be a tuple or list of block numbers')
        if not 1 <= len(blocks) <= _REPLICA_MAX_REPAIR_BLOCKS:
            raise ValueError('between 1 and 64 blocks may be repaired at once')
        requested = tuple(blocks)
        if any(isinstance(b, bool) or not isinstance(b, int)
               for b in requested):
            raise ValueError('block numbers must be ints')
        if any(not 0 <= b < self._block_count for b in requested):
            raise ValueError('block numbers must be valid for this archive')
        if len(set(requested)) != len(requested):
            raise ValueError('block numbers must be unique')

        self._busy = True
        try:
            damaged = []
            try:
                for block in sorted(set(requested)):
                    if self._effective_block(block) is None:
                        damaged.append(block)
            except ReplicaError:
                raise
            except OSError as error:
                raise ReplicaError(LOCAL_IO, str(error)) from error

            if not damaged:
                # Nothing to do: no backup traffic, no callback.
                return ()

            try:
                for block in damaged:
                    # Re-verified now; an earlier fallback read cannot vouch
                    # for a repair and stale staged bytes are never reused.
                    data = self._backup_block(block)
                    self._stage_block(block, data)

                self._write_batch_record(self._pending_path, damaged)
                # Everything needed by the batch is now durable and the
                # batch is still fully uncommitted.
                if before_commit is not None:
                    before_commit()
                # Publish commit intent only after the hook: this is the
                # durable boundary between "roll back" and "finish".
                self._write_batch_record(self._commit_path, damaged)
                self._commit_batch(damaged)
            except BaseException:
                # Restore the pre-batch local coverage before propagating.
                # An exception from before_commit reaches the caller as-is;
                # a hard process exit is handled by _recover on next open.
                self._discard_batch(damaged)
                raise
            return tuple(damaged)
        finally:
            self._busy = False

    def _stage_block(self, block, data):
        path = os.path.join(self._staging_dir, str(block))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError('short write to repair staging file')
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsync_dir(self._staging_dir)
        except OSError as error:
            raise ReplicaError(LOCAL_IO, str(error)) from error

    def _write_batch_record(self, path, blocks):
        tmp_path = path + '.tmp'
        try:
            fd = os.open(tmp_path,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, json.dumps({'blocks': list(blocks)},
                                        sort_keys=True).encode('utf-8'))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, path)
            _fsync_dir(self._workspace)
        except OSError as error:
            raise ReplicaError(LOCAL_IO, str(error)) from error

    def _commit_batch(self, blocks):
        try:
            for block in blocks:
                source = os.path.join(self._staging_dir, str(block))
                target = self._repair_path(block)
                if not os.path.exists(target):
                    os.replace(source, target)
            _fsync_dir(self._repairs_dir)
            self._clear_staging()
            # Remove pending first: if the process dies between the two
            # unlinks, the surviving commit marker still identifies the batch
            # as committed, so recovery re-runs the idempotent finish instead
            # of rolling the committed repairs back.
            self._unlink_quiet(self._pending_path)
            _fsync_dir(self._workspace)
            self._unlink_quiet(self._commit_path)
            _fsync_dir(self._workspace)
        except OSError as error:
            raise ReplicaError(LOCAL_IO, str(error)) from error

    def _discard_batch(self, blocks):
        """Best-effort removal of an uncommitted batch's workspace traces."""
        for block in blocks:
            for directory in (self._staging_dir, self._repairs_dir):
                path = os.path.join(directory, str(block))
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
        try:
            self._clear_staging()
        except OSError:
            pass
        for path in (self._commit_path, self._pending_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError:
                pass
        try:
            _fsync_dir(self._staging_dir)
            _fsync_dir(self._workspace)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Skewed-clock gateway timeout correlation
# ---------------------------------------------------------------------------

TRACE_CLOCK_INCONSISTENT = 'clock_inconsistent'
# READ_FAILED = 'read_failed' is already defined above.

TRACE_MATCHED = 'matched'
TRACE_NO_BACKEND = 'no_backend'
TRACE_UNKNOWN = 'unknown'

_TRACE_NAME_RE = re.compile(r'[A-Za-z0-9_-]{1,32}\Z')
_TRACE_MAX_SOURCES = 3
_TRACE_MAX_PROBES = 64
_TRACE_MAX_TIMEOUTS = 4096
_TRACE_MAX_POSITIONS = 65536
_TRACE_MAX_GAPS = 128
_TRACE_MAX_LOOKBACK = 60000
_TRACE_MAX_TIME = 2 ** 53 - 1
_TRACE_MAX_DELTA = 2 ** 53 - 1


class TraceError(Exception):
    """Rejection raised by clock calibration and timeout correlation.

    ``reason`` is :data:`TRACE_CLOCK_INCONSISTENT` when no single clock
    offset satisfies every probe of a source, or :data:`READ_FAILED` when a
    backend position cannot be read or serves an illegal entry. ``source``
    names the offending backend source (or ``None`` when not applicable).
    """

    def __init__(self, reason, source=None, message=None):
        super().__init__(message or reason)
        self.reason = reason
        self.source = source


def _require_int(value, label):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError('%s must be an int' % label)
    return value


def _require_trace_name(value, label):
    if not isinstance(value, str) or not _TRACE_NAME_RE.match(value):
        raise ValueError('%s must be 1-32 ASCII letters, digits, '
                         'underscores or hyphens' % label)
    return value


def _require_time(value, label):
    _require_int(value, label)
    if not 0 <= value <= _TRACE_MAX_TIME:
        raise ValueError('%s must be between 0 and 2**53-1' % label)
    return value


def calibrate_clocks(probes):
    """Compute the feasible integer clock-offset interval of each source.

    *probes* maps a source name to a sequence of
    ``(sent, received_local, replied_local, arrived)`` probes. A source's
    fixed offset ``delta`` converts local time to gateway time and must
    satisfy ``sent <= received_local + delta`` and
    ``replied_local + delta <= arrived`` for every probe. The returned
    mapping gives the inclusive ``(lo, hi)`` integer interval per source.
    A source with no feasible offset raises :class:`TraceError`
    (``clock_inconsistent``); no partial results are returned.
    """
    if not isinstance(probes, dict):
        raise ValueError('probes must be a dict keyed by source name')
    if not 1 <= len(probes) <= _TRACE_MAX_SOURCES:
        raise ValueError('between 1 and 3 sources are supported')
    names = sorted(probes)
    bounds = {}
    for name in names:
        _require_trace_name(name, 'source name')
        sequence = probes[name]
        if not isinstance(sequence, (tuple, list)):
            raise ValueError('probes for %r must be a tuple or list' % name)
        if not 1 <= len(sequence) <= _TRACE_MAX_PROBES:
            raise ValueError('source %r needs 1-64 probes' % name)
        lower = -_TRACE_MAX_DELTA
        upper = _TRACE_MAX_DELTA
        for probe in sequence:
            if not isinstance(probe, (tuple, list)) or len(probe) != 4:
                raise ValueError('each probe must be a 4-field tuple')
            sent, received_local, replied_local, arrived = probe
            _require_time(sent, 'probe sent time')
            _require_time(received_local, 'probe received_local time')
            _require_time(replied_local, 'probe replied_local time')
            _require_time(arrived, 'probe arrived time')
            if sent > arrived or received_local > replied_local:
                raise ValueError('probe ordering is illegal')
            probe_lo = sent - received_local
            probe_hi = arrived - replied_local
            if probe_lo > probe_hi:
                # No offset can satisfy this single probe: the probe itself
                # is malformed rather than conflicting with its peers.
                raise ValueError('probe admits no feasible clock offset')
            if probe_lo > lower:
                lower = probe_lo
            if probe_hi < upper:
                upper = probe_hi
        if lower > upper:
            raise TraceError(TRACE_CLOCK_INCONSISTENT, names[0])
        bounds[name] = (lower, upper)
    return bounds


class _TraceSource:
    __slots__ = ('name', 'count', 'get', 'gaps', 'lo', 'hi')

    def __init__(self, name, count, get, gaps, bounds):
        self.name = name
        self.count = count
        self.get = get
        self.gaps = gaps
        self.lo, self.hi = bounds


class _TraceReader:
    """Position-indexed reader with a per-timeout cache and failure mapping."""

    def __init__(self, source):
        self._source = source
        self._cache = {}

    def read(self, index):
        entry = self._cache.get(index)
        if entry is not None:
            return entry
        try:
            entry = self._source.get(index)
        except OSError as error:
            raise TraceError(READ_FAILED, self._source.name, str(error)) \
                from error
        if (not isinstance(entry, (tuple, list)) or len(entry) != 3
                or not isinstance(entry[0], str)
                or not _TRACE_NAME_RE.match(entry[0])):
            raise TraceError(READ_FAILED, self._source.name,
                             'illegal backend entry shape')
        request_id, local_ms, row_id = entry
        if (isinstance(local_ms, bool) or not isinstance(local_ms, int)
                or not 0 <= local_ms <= _TRACE_MAX_TIME):
            raise TraceError(READ_FAILED, self._source.name,
                             'illegal backend entry time')
        if not isinstance(row_id, str) or not _TRACE_NAME_RE.match(row_id):
            raise TraceError(READ_FAILED, self._source.name,
                             'illegal backend row id')
        entry = (request_id, local_ms, row_id)
        self._cache[index] = entry
        return entry


def _first_key_above(reader, count, request_id, local_ms, row_id):
    """First position whose composite key is strictly above the given key."""
    target = (request_id, local_ms, row_id)
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi) // 2
        rid, stamp, row = reader.read(mid)
        if (rid, stamp, row) > target:
            hi = mid
        else:
            lo = mid + 1
    return lo


# Row ids use [A-Za-z0-9_-]; 'z' (0x7A) is outside that alphabet, so an
# equal-length sentinel sorts strictly above every legal row id.
_ROW_MAX = 'z' * 32


def _select_entries(reader, source, request_id, window_lo, window_hi):
    """Build (local_ms, row_id, seg_lo, seg_hi) segments for one timeout.

    Each segment covers the inclusive delta interval in which that entry is
    the latest window entry for its request; segments are returned in
    ascending local-time order (which is also ascending delta order). Only
    two binary searches plus one linear walk over the candidate slice are
    needed, so positions outside the slice are never read.
    """
    count = source.count
    # An entry can land in the window only when
    # window_lo <= stamp + delta <= window_hi, i.e.
    # window_lo - hi <= stamp <= window_hi - lo. Composite-key searches with
    # row sentinels turn each stamp bound into a single position bound.
    left = _first_key_above(reader, count, request_id,
                            window_lo - source.hi - 1, _ROW_MAX)
    # First key strictly above (request_id, window_hi - lo, +inf): this
    # keeps every row whose stamp equals the inclusive upper bound.
    right = _first_key_above(reader, count, request_id,
                             window_hi - source.lo, _ROW_MAX)
    # Walk the distinct stamps of this request inside the candidate slice,
    # keeping the lexicographically smallest row id at each stamp.
    distinct = []
    index = left
    while index < right:
        rid, stamp, row = reader.read(index)
        if rid != request_id:
            break
        distinct.append((stamp, row))
        index += 1
        while index < right:
            next_rid, next_stamp, _ = reader.read(index)
            if next_rid != rid or next_stamp != stamp:
                break
            index += 1
    segments = []
    for position, (stamp, row) in enumerate(distinct):
        seg_lo = max(source.lo, window_lo - stamp)
        seg_hi = min(source.hi, window_hi - stamp)
        if position + 1 < len(distinct):
            # The next, strictly later stamp wins as soon as it enters the
            # window (under one shared delta its projection is always ahead);
            # that entry's window-entry delta ends this segment.
            next_stamp = distinct[position + 1][0]
            seg_hi = min(seg_hi, window_lo - next_stamp - 1)
        if seg_lo <= seg_hi:
            segments.append((stamp, row, seg_lo, seg_hi))
    return segments


def _candidate_at_delta(segments, delta):
    """Return the (local_ms, row_id) candidate selected at one delta."""
    for stamp, row, seg_lo, seg_hi in segments:
        if seg_lo <= delta <= seg_hi:
            return (stamp, row)
    return None


def _gap_meets_window(source, delta, window_lo, window_hi):
    """Whether a source's shifted gaps intersect the closed lookup window."""
    for local_lo, local_hi in source.gaps:
        gap_lo = local_lo + delta
        gap_hi = local_hi + delta
        if gap_hi >= window_lo and gap_lo <= window_hi:
            return True
    return False


def _gap_meets_candidate_interval(source, delta, candidate_time, window_hi):
    """Whether shifted gaps intersect the closed [candidate time, timeout]."""
    for local_lo, local_hi in source.gaps:
        gap_lo = local_lo + delta
        gap_hi = local_hi + delta
        if gap_hi >= candidate_time and gap_lo <= window_hi:
            return True
    return False


def _decide(source_specs, readers, request_id, window_lo, window_hi):
    selections = []
    for source, reader in zip(source_specs, readers):
        selections.append(_select_entries(
            reader, source, request_id, window_lo, window_hi))

    # Enumerate every feasible integer delta combination. Calibration
    # intervals are small (the probes that produced them bound the offset
    # range), and the segment lookup makes each combination's candidate,
    # winner and gap checks cheap, so exact enumeration beats any
    # interval-existence reasoning that could mix independent variables.
    delta_axes = [range(source.lo, source.hi + 1)
                  for source in source_specs]
    backends = set()
    saw_empty = False
    saw_blocked = False
    for deltas in itertools.product(*delta_axes):
        candidates = [
            _candidate_at_delta(segments, delta)
            for segments, delta in zip(selections, deltas)
        ]
        present = [index for index, candidate in enumerate(candidates)
                   if candidate is not None]
        if not present:
            if any(_gap_meets_window(source, deltas[index],
                                     window_lo, window_hi)
                   for index, source in enumerate(source_specs)):
                saw_blocked = True
            else:
                saw_empty = True
            continue

        # Latest gateway time wins; exact ties use (source name, row_id).
        ranked = []
        for index in present:
            stamp, row = candidates[index]
            ranked.append((stamp + deltas[index],
                           source_specs[index].name, row, index))
        _, winner_name, winner_row, winner_index = sorted(
            ranked, key=lambda item: (-item[0], item[1], item[2]))[0]
        candidate_time = candidates[winner_index][0] + deltas[winner_index]
        # With a candidate present, every source's gaps are tested against
        # the winner interval, including sources without their own candidate.
        if any(_gap_meets_candidate_interval(
                source, deltas[index], candidate_time, window_hi)
                for index, source in enumerate(source_specs)):
            saw_blocked = True
        else:
            backends.add((winner_name, winner_row))

    if not saw_blocked and not saw_empty and len(backends) == 1:
        return TRACE_MATCHED, next(iter(backends))
    if not saw_blocked and not backends and saw_empty:
        return TRACE_NO_BACKEND, None
    return TRACE_UNKNOWN, None



def _validate_gaps(gaps, source_name):
    if not isinstance(gaps, (tuple, list)):
        raise ValueError('gaps for %r must be a tuple or list' % source_name)
    if len(gaps) > _TRACE_MAX_GAPS:
        raise ValueError('source %r supports at most 128 gaps' % source_name)
    normalized = []
    previous_end = None
    for gap in gaps:
        if not isinstance(gap, (tuple, list)) or len(gap) != 2:
            raise ValueError('each gap must be a (start, end) pair')
        local_lo, local_hi = gap
        _require_time(local_lo, 'gap start')
        _require_time(local_hi, 'gap end')
        if local_lo > local_hi:
            raise ValueError('gap start must not exceed gap end')
        if previous_end is not None and local_lo <= previous_end:
            raise ValueError('gaps must be sorted and non-overlapping')
        normalized.append((local_lo, local_hi))
        previous_end = local_hi
    return normalized


def correlate_timeouts(timeouts, sources, clock_bounds, *, lookback=20):
    """Locate the backend that handled each gateway timeout.

    Returns one ``(ticket, status, backend)`` tuple per timeout, in input
    order. ``status`` is :data:`TRACE_MATCHED` with the
    ``(source name, row_id)`` backend when every feasible clock-offset
    combination points at the same position, :data:`TRACE_NO_BACKEND` when
    every combination shows no candidate and no interfering gap, or
    :data:`TRACE_UNKNOWN` otherwise. Unreadable or illegal backend entries
    raise :class:`TraceError` (``read_failed``) naming the source; the call
    is side-effect free and may be retried after repair.
    """
    if not isinstance(timeouts, (tuple, list)):
        raise ValueError('timeouts must be a tuple or list')
    if not 1 <= len(timeouts) <= _TRACE_MAX_TIMEOUTS:
        raise ValueError('between 1 and 4096 timeouts per batch')
    _require_int(lookback, 'lookback')
    if not 0 <= lookback <= _TRACE_MAX_LOOKBACK:
        raise ValueError('lookback must be between 0 and 60000')
    if not isinstance(sources, dict):
        raise ValueError('sources must be a dict keyed by source name')
    if not 1 <= len(sources) <= _TRACE_MAX_SOURCES:
        raise ValueError('between 1 and 3 sources are supported')
    if not isinstance(clock_bounds, dict):
        raise ValueError('clock_bounds must be a dict keyed by source name')
    if set(sources) != set(clock_bounds):
        raise ValueError('sources and clock_bounds must name the same keys')

    normalized_timeouts = []
    seen_tickets = set()
    for timeout in timeouts:
        if not isinstance(timeout, (tuple, list)) or len(timeout) != 3:
            raise ValueError('each timeout must be a 3-field tuple')
        ticket, request_id, gateway_ms = timeout
        _require_trace_name(ticket, 'ticket')
        if ticket in seen_tickets:
            raise ValueError('tickets must be unique within a batch')
        seen_tickets.add(ticket)
        _require_trace_name(request_id, 'request_id')
        _require_time(gateway_ms, 'gateway_ms')
        normalized_timeouts.append((ticket, request_id, gateway_ms))
    source_specs = []
    for name in sorted(sources):
        _require_trace_name(name, 'source name')
        spec = sources[name]
        if not isinstance(spec, (tuple, list)) or len(spec) != 3:
            raise ValueError('source %r must provide (count, get, gaps)'
                             % name)
        count, get, gaps = spec
        _require_int(count, 'backend position count')
        if not 0 <= count <= _TRACE_MAX_POSITIONS:
            raise ValueError('source %r supports 0-65536 positions' % name)
        if not callable(get):
            raise ValueError('get for source %r must be callable' % name)
        normalized_gaps = _validate_gaps(gaps, name)
        bounds = clock_bounds[name]
        if not isinstance(bounds, (tuple, list)) or len(bounds) != 2:
            raise ValueError('clock bound for %r must be a (lo, hi) pair'
                             % name)
        lo, hi = bounds
        if isinstance(lo, bool) or isinstance(hi, bool) \
                or not isinstance(lo, int) or not isinstance(hi, int):
            raise ValueError('clock bounds for %r must be ints' % name)
        if not -_TRACE_MAX_DELTA <= lo <= hi <= _TRACE_MAX_DELTA:
            raise ValueError('clock bounds for %r are illegal' % name)
        source_specs.append(_TraceSource(name, count, get,
                                         normalized_gaps, (lo, hi)))

    results = []
    for ticket, request_id, gateway_ms in normalized_timeouts:
        window_hi = gateway_ms
        window_lo = max(0, gateway_ms - lookback)
        readers = [_TraceReader(source) for source in source_specs]
        status, backend = _decide(source_specs, readers, request_id,
                                  window_lo, window_hi)
        results.append((ticket, status, backend))
    return tuple(results)


# ---------------------------------------------------------------------------
# Seekable deduplicated archive: a range-readable body plus a JSON manifest
# ---------------------------------------------------------------------------

# Per-event batch read statuses returned by read_seek_events.
SEEK_OK = 'ok'
SEEK_OVER_BUDGET = 'over_budget'
SEEK_UNAVAILABLE = 'unavailable'

_SEEK_FORMAT = 'seek-archive/1'
_SEEK_MAX_SIZE = 64 * 1024 * 1024
_SEEK_MAX_READ = 65536
_SEEK_MAX_LINE = 4096
_SEEK_MAX_EVENT = 16384
_SEEK_MAX_HEADERS = 8192
_SEEK_MAX_BLOCK = 32 * 1024
_SEEK_MAX_BLOCKS = 16384
_SEEK_MAX_ORDINALS = 64
_SEEK_MAX_QUOTA = 4 * 1024 * 1024


class SeekArchiveError(Exception):
    """Named rejection raised by :func:`build_seek_archive`.

    ``reason`` is :data:`INVALID_LOG` when the sealed log violates the
    inherited UTF-8/line/event/header contract or a size limit,
    :data:`READ_FAILED` when the source ``read_at`` raises :class:`OSError`
    or breaks its exact-length ``bytes`` contract, and
    :data:`WRITE_FAILED` when staging, fsync or the atomic destination
    replace fails. A failed build leaves any pre-existing destination
    untouched and removes every staging byte.
    """

    def __init__(self, reason, message=None):
        super().__init__(message or reason)
        self.reason = reason


class _SeekSourceReader:
    """Strict streaming physical-line reader over the build source callback.

    Every source byte is requested at most once in chunks of at most 64 KiB;
    the sum of requested counts is exactly the declared ``size``. A callback
    that raises :class:`OSError` or returns anything other than exactly the
    requested number of bytes is a :data:`READ_FAILED` build error.
    """

    def __init__(self, read_at, size):
        self._read_at = read_at
        self.size = size
        self._cursor = 0          # next source offset to fetch
        self._buf = b''           # fetched but not yet parsed bytes
        self._pos = 0             # parse position inside _buf
        self.bytes_requested = 0

    def tell(self):
        """Source offset of the next byte the parser will consume."""
        return self._cursor - (len(self._buf) - self._pos)

    def _fetch(self, offset, count):
        try:
            chunk = self._read_at(offset, count)
        except OSError as error:
            raise SeekArchiveError(READ_FAILED,
                                   'source read_at failed: %s' % error) \
                from error
        if not isinstance(chunk, bytes) or len(chunk) != count:
            raise SeekArchiveError(
                READ_FAILED,
                'source read_at must return exactly %d bytes' % count)
        self.bytes_requested += count
        return chunk

    def _fill(self):
        """Compact the consumed prefix and fetch one more chunk.

        Returns ``True`` when at least one parsed byte is available.
        """
        if self._pos:
            self._buf = self._buf[self._pos:]
            self._pos = 0
        if self._buf:
            return True
        if self._cursor >= self.size:
            return False
        count = min(_SEEK_MAX_READ, self.size - self._cursor)
        chunk = self._fetch(self._cursor, count)
        self._cursor += count
        self._buf = chunk
        return True

    def readline(self):
        """Return the next physical line, keeping its trailing ``\\n``.

        Returns ``b''`` at a clean EOF. A final fragment without a newline is
        returned as-is (the builder rejects it as a half physical line).
        """
        pieces = []
        while True:
            newline = self._buf.find(b'\n', self._pos)
            if newline >= 0:
                end = newline + 1
                pieces.append(self._buf[self._pos:end])
                self._pos = end
                return b''.join(pieces)
            tail = self._buf[self._pos:]
            if tail:
                pieces.append(tail)
            self._pos = len(self._buf)
            if not self._fill():
                return b''.join(pieces)


def build_seek_archive(read_at, destination, *, size):
    """Build a range-readable deduplicated archive from a sealed log.

    The immutable source is parsed with the same contract as the intake and
    forensics lanes: UTF-8 level headers (``INFO``/``WARN``/``ERROR`` plus a
    tab), whitespace-indented continuation lines, 4,096-byte physical
    lines, 16,384-byte events and at most 8,192 headers; at least one event
    is required and a trailing half line is invalid.

    Each event's raw bytes are split at its header-line boundary into at most
    two pieces -- the exact header physical line and the concatenation of
    its continuation lines. Identical pieces are stored once as content
    blocks (keyed by their SHA-256), so repeated stacks and byte-identical
    events share block numbers while every event keeps its own source
    ``start``/``end`` range and ordinal. Blocks are appended to the staging
    body in first-reference order, so block numbers are exactly body order.

    The destination is replaced atomically only after the whole body is
    written and synced; on any failure the previous destination survives and
    the staging file is removed. Returns a JSON-serializable manifest.
    """
    if not callable(read_at):
        raise ValueError('read_at must be callable')
    try:
        destination = os.fspath(destination)
    except TypeError as error:
        raise ValueError('destination must be a path-like object') from error
    if not isinstance(destination, str):
        raise ValueError('destination must be a str or path-like object')
    if isinstance(size, bool) or not isinstance(size, int):
        raise ValueError('size must be an int')
    if not 1 <= size <= _SEEK_MAX_SIZE:
        raise ValueError('size must be between 1 byte and 64 MiB')
    destination_dir = os.path.dirname(destination) or '.'

    try:
        tmp_fd, tmp_path = tempfile.mkstemp(prefix='.seek-archive-',
                                            suffix='.tmp',
                                            dir=destination_dir)
    except OSError as error:
        raise SeekArchiveError(WRITE_FAILED,
                               'cannot create archive staging file: %s'
                               % error) from error

    tmp_open = True
    tmp_path_live = True
    try:
        reader = _SeekSourceReader(read_at, size)
        block_digests = {}          # sha256 hex -> zero-based block number
        blocks = []                 # manifest block entries, block order
        events = []                 # manifest event entries, ordinal order
        body_offset = 0

        def intern_block(piece):
            """Store *piece* once; return its block number.

            A new unique piece is appended whole to the staging body.
            """
            nonlocal body_offset
            digest = hashlib.sha256(piece).hexdigest()
            block_id = block_digests.get(digest)
            if block_id is not None:
                return block_id
            if not 1 <= len(piece) <= _SEEK_MAX_BLOCK:
                raise SeekArchiveError(
                    INVALID_LOG,
                    'archive block piece is %d bytes, outside 1..32 KiB'
                    % len(piece))
            if len(blocks) >= _SEEK_MAX_BLOCKS:
                raise SeekArchiveError(
                    INVALID_LOG, 'archive block limit of %d reached'
                    % _SEEK_MAX_BLOCKS)
            block_id = len(blocks)
            try:
                view = memoryview(piece)
                while view:
                    written = os.write(tmp_fd, view)
                    if written <= 0:
                        raise OSError('short write to archive body')
                    view = view[written:]
            except OSError as error:
                raise SeekArchiveError(
                    WRITE_FAILED, 'archive body write failed: %s'
                    % error) from error
            blocks.append({
                'offset': body_offset,
                'size': len(piece),
                'sha256': digest,
            })
            block_digests[digest] = block_id
            body_offset += len(piece)
            return block_id

        # Current event being assembled.
        pending_start = None
        pending_header = None
        pending_cont = None          # bytearray of continuation raw lines
        pending_bytes = 0
        header_count = 0

        def finish_event(end):
            if pending_header is None:
                return
            header_block = intern_block(pending_header)
            needed = [header_block]
            if pending_cont:
                cont_block = intern_block(pending_cont)
                needed.append(cont_block)
            events.append({
                'start': pending_start,
                'end': end,
                'blocks': needed,
            })

        while True:
            line_start = reader.tell()
            raw = reader.readline()
            if not raw:
                break
            if not raw.endswith(b'\n'):
                raise SeekArchiveError(
                    INVALID_LOG, 'trailing half physical line in sealed log')
            if len(raw) > _SEEK_MAX_LINE:
                raise SeekArchiveError(
                    INVALID_LOG, 'physical line exceeds 4096 bytes')
            try:
                text = raw[:-1].decode('utf-8')
            except UnicodeError as error:
                raise SeekArchiveError(
                    INVALID_LOG, 'physical line is not valid UTF-8') \
                    from error
            level, sep, _content = text.partition('\t')
            is_header = bool(sep) and level in _LEVELS
            if is_header:
                # A new header ends the previous event at this line's start.
                if pending_header is not None:
                    finish_event(line_start)
                header_count += 1
                if header_count > _SEEK_MAX_HEADERS:
                    raise SeekArchiveError(
                        INVALID_LOG, 'event header limit of %d reached'
                        % _SEEK_MAX_HEADERS)
                pending_start = line_start
                pending_header = raw
                pending_cont = bytearray()
                pending_bytes = len(raw)
            elif text.startswith((' ', '\t')) and pending_header is not None:
                if pending_bytes + len(raw) > _SEEK_MAX_EVENT:
                    raise SeekArchiveError(
                        INVALID_LOG, 'event exceeds 16384 bytes')
                pending_cont.extend(raw)
                pending_bytes += len(raw)
            else:
                raise SeekArchiveError(
                    INVALID_LOG,
                    'line is neither a level header nor an indented '
                    'continuation')

        if pending_header is None:
            raise SeekArchiveError(INVALID_LOG,
                                   'sealed log contains no complete event')
        # Lossless EOF sits on a complete-line boundary; the tail event ends
        # exactly at the declared source size.
        finish_event(size)

        if reader.bytes_requested > size:
            # Defensive: the reader is built to request exactly size bytes.
            raise SeekArchiveError(READ_FAILED,
                                   'source read volume exceeded size')

        manifest = {
            'format': _SEEK_FORMAT,
            'size': size,
            'body_size': body_offset,
            'events': events,
            'blocks': blocks,
        }

        try:
            os.fsync(tmp_fd)
            os.close(tmp_fd)
        except OSError as error:
            raise SeekArchiveError(
                WRITE_FAILED, 'archive body sync failed: %s' % error) \
                from error
        tmp_open = False
        try:
            os.replace(tmp_path, destination)
        except OSError as error:
            raise SeekArchiveError(
                WRITE_FAILED, 'cannot replace destination: %s' % error) \
                from error
        tmp_path_live = False
        # Directory fsync is durability best effort; the file itself was
        # fsynced and the rename is atomic.
        try:
            _fsync_dir(destination_dir)
        except OSError:
            pass
        return manifest
    finally:
        if tmp_open:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_path_live:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            except OSError:
                pass


def _validate_seek_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ValueError('manifest must be a JSON-roundtripped mapping')
    events = manifest.get('events')
    blocks = manifest.get('blocks')
    if not isinstance(events, list) or not isinstance(blocks, list):
        raise ValueError('manifest must contain events and blocks lists')
    return events, blocks


def read_seek_events(manifest, read_at, ordinals, *, max_bytes):
    """Read requested events from a range-readable seek archive.

    *manifest* is the JSON-roundtripped result of :func:`build_seek_archive`
    (trusted). *ordinals* are 1-64 distinct valid event zero-based numbers in
    request-priority order; *max_bytes* is the whole-block egress quota in
    ``0..4 MiB``. Every argument is validated before any remote request.

    Admission is decided entirely upfront in request order against whole
    block sizes: an event is admitted when the not-yet-reserved blocks it
    needs fit within the remaining quota; an event that does not fit is
    ``over_budget`` and reserves nothing, so later events keep their chance.
    Each reserved block is fetched exactly once at its manifest
    ``(offset, size)`` and only used after exact-type, exact-length and
    SHA-256 verification. A failed block makes every admitted event relying
    on it ``unavailable``; independent admitted events are still delivered.
    The returned tuple follows *ordinals* order with
    ``(ordinal, status, data_or_None)`` triples.
    """
    if not callable(read_at):
        raise ValueError('read_at must be callable')
    events, blocks = _validate_seek_manifest(manifest)
    if isinstance(ordinals, (str, bytes, bytearray)) or not hasattr(
            ordinals, '__iter__'):
        raise ValueError('ordinals must be an ordered sequence of numbers')
    try:
        ordinal_values = list(ordinals)
    except TypeError as error:
        raise ValueError('ordinals must be an ordered sequence of numbers'
                         ) from error
    if not 1 <= len(ordinal_values) <= _SEEK_MAX_ORDINALS:
        raise ValueError('ordinals must contain between 1 and 64 entries')
    normalized = []
    seen_ordinals = set()
    for ordinal in ordinal_values:
        if isinstance(ordinal, bool) or not isinstance(ordinal, int):
            raise ValueError('each ordinal must be an int')
        if not 0 <= ordinal < len(events):
            raise ValueError('ordinal %d is outside the manifest events'
                             % ordinal)
        if ordinal in seen_ordinals:
            raise ValueError('ordinals must be distinct')
        seen_ordinals.add(ordinal)
        normalized.append(ordinal)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise ValueError('max_bytes must be an int')
    if not 0 <= max_bytes <= _SEEK_MAX_QUOTA:
        raise ValueError('max_bytes must be between 0 and 4 MiB')

    # ---- Upfront admission against whole, deduplicated block bytes -------
    reserved = set()
    reserved_bytes = 0
    admitted_blocks = {}
    admitted = set()
    for ordinal in normalized:
        needed = tuple(events[ordinal]['blocks'])
        new_bytes = 0
        for block_id in needed:
            if block_id not in reserved:
                new_bytes += blocks[block_id]['size']
        if reserved_bytes + new_bytes <= max_bytes:
            admitted.add(ordinal)
            admitted_blocks[ordinal] = needed
            for block_id in needed:
                reserved.add(block_id)
            reserved_bytes += new_bytes

    # ---- Fetch every reserved block exactly once, verify before use -----
    verified = {}
    failed_blocks = set()
    for block_id in sorted(reserved):
        record = blocks[block_id]
        offset = record['offset']
        length = record['size']
        digest = record['sha256']
        try:
            data = read_at(offset, length)
        except OSError:
            failed_blocks.add(block_id)
            continue
        if not isinstance(data, bytes) or len(data) != length:
            failed_blocks.add(block_id)
            continue
        if hashlib.sha256(data).hexdigest() != digest:
            failed_blocks.add(block_id)
            continue
        verified[block_id] = data

    # ---- Assemble results in request order ------------------------------
    results = []
    for ordinal in normalized:
        if ordinal not in admitted:
            results.append((ordinal, SEEK_OVER_BUDGET, None))
            continue
        needed = admitted_blocks[ordinal]
        if any(block_id in failed_blocks for block_id in needed):
            results.append((ordinal, SEEK_UNAVAILABLE, None))
            continue
        try:
            # blocks[] order is the builder's assembly order: header line
            # first, then the concatenated indentation continuation lines.
            data = b''.join(verified[block_id] for block_id in needed)
        except KeyError:
            results.append((ordinal, SEEK_UNAVAILABLE, None))
            continue
        results.append((ordinal, SEEK_OK, data))
    return tuple(results)
