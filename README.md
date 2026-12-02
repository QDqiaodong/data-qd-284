# Multiline log intake through rotation

## Single-file baseline: `Collector`

`Collector.poll` reads new UTF-8 bytes from an application log and returns structured events. Headers start with `INFO`, `WARN` or `ERROR`, followed by a tab and text. A whitespace-prefixed line belongs to the preceding event. Newlines delimit input, and a partial last line stays pending. The collector holds the open descriptor for the old generation even after rename so it can finish reading continuations from the old producer.

After the application seals the old writer and the caller drains complete lines, `rotate` verifies a replacement inode and emits the last pending event from the old file. It refuses to switch with unread old bytes. Events carry their generation. Malformed lines and byte-limit errors fail the poll without advancing the parser cursor. The single-reader baseline expects trusted, append-only regular files, a rename followed by a replacement, and an explicit handoff. It keeps cursor and partial event state in memory. Copy-truncation and catching multiple rotations that occur before handoff are outside this contract.

## Rotating collector with two consumers: `RotationCollector`

`RotationCollector` keeps several log generations in a bounded retention set and feeds two lanes from one process:

- the **alert** lane receives only complete `ERROR` events, in the order their events were committed, and may jump over an unsealed older generation;
- the **audit** lane receives every event ordered by generation and source offset and cannot pass an unsealed front generation.

Bodies that still have to be delivered are staged in temporary files inside an exclusive, initially empty `workspace`; a 48 MiB backlog therefore adds only a few MiB of resident memory. Each lane has at most one unacknowledged batch: re-calling `read` replays the same token, offsets and records regardless of the new `limit`. `ack` only confirms the lane's current batch. A generation occupies a retention slot from `attach` until it is sealed and both lanes have acknowledged everything it owes.

```python
from tail import RotationCollector, RotationError

with RotationCollector(workspace) as collector:
    generation = collector.attach(active_log)
    collector.scan(generation)                       # parse complete lines
    token, records = collector.read('alert')         # (token, ((offset, Event), ...))
    collector.ack('alert', token)
```

Rejections carry a machine-readable cause on `RotationError.reason`: `duplicate_source`, `retention_full`, `unread_bytes`, `sealed`, `unknown_generation`, plus `open_error` / `read_failed` for I/O problems.

### When a seal is refused

A half physical line, or any unread byte, makes `seal` fail with `unread_bytes` without moving the cursor. The caller finishes the line through the still-open old writer, drains it with `scan`, and retries:

```python
try:
    collector.seal(generation)
except RotationError as error:
    assert error.reason == 'unread_bytes'
    old_writer.write(b'ial\n')       # complete the partial stack frame
    old_writer.flush()
    collector.scan(generation)
    committed = collector.seal(generation)   # 1 commits the tail event, 0 if empty
```

A failed `scan` (bad header, over-long line or event, read error) is atomic: the cursor, the half-built event and both lanes' deliverable ranges stay at their pre-call state, and batches already handed out remain replayable. Fix the offending bytes and call `scan` again; events keep the source byte offsets they would have had originally.

### When the two lanes acknowledge at different speeds

Each lane progresses independently. A generation is only released after it is sealed **and** both lanes have no outstanding events or batches. Until then a new `attach` can fail with `retention_full`; keep polling/acking the lagging lane and retry the registration:

```python
audit_token, _ = collector.read('audit')
collector.ack('audit', audit_token)
# Alert still owes an ERROR: the slot stays occupied.
try:
    collector.attach(new_log)
except RotationError as error:
    assert error.reason == 'retention_full'
alert_token, _ = collector.read('alert')
collector.ack('alert', alert_token)   # slot frees; the next attach gets the next id
```

Tokens are lane-scoped: an audit token passed to `ack('alert', ...)` returns `False` and changes nothing.

## Sealed-snapshot forensics: `scan_coverage` and `export_evidence`

A stopped log is offered as an immutable byte snapshot plus a list of byte intervals the storage layer cannot vouch for. Two functions work from a single `read_at(offset, count)` callback that returns exactly `count` trustworthy bytes; bytes inside a damaged interval are never requested.

- `scan_coverage(read_at, *, size, damaged)` returns the merged, half-open `(start, end)` unknown ranges sorted by source offset. The complement of those ranges is exactly the bytes of fully deliverable multiline events. A physical line or event cut by damage, the damaged bytes themselves, and every line before the next trustworthy header after a gap are unknown; malformed complete lines in a trusted region raise `EvidenceError(reason='invalid_log')`.
- `export_evidence(read_at, destination, *, size, damaged, incident_ids, max_bytes)` tracks the latest `ERROR`/`BEGIN <id>` and matching `INFO`/`END <id>` disposition per id, then publishes the raw source bytes of every closed disposition when all requested ids are `closed` and the merged span union fits `max_bytes`. The destination is replaced atomically; every other outcome leaves it untouched.

```python
from tail import export_evidence, EvidenceError

with open('service.sealed', 'rb') as source:
    snapshot = source.read()

def read_at(offset, count):
    return snapshot[offset:offset + count]

try:
    result = export_evidence(
        read_at, '/var/evidence/alpha.bin',
        size=len(snapshot),
        damaged=((4820, 4900),),
        incident_ids=('alpha',),
        max_bytes=1_048_576,
    )
except EvidenceError as error:
    # 'read_failed': read_at raised OSError or broke its length contract;
    # 'write_failed': staging or the atomic replace failed;
    # 'invalid_log': a trusted complete line is malformed. Retry after repair.
    print('evidence error:', error.reason)
else:
    print(result['status'], result['incidents'], result['size'])
```

### Reading the decision in the returned dictionary

The result always carries `status`, `incidents`, `unknown`, `spans` and `size`. Use them to distinguish the three non-exceptional outcomes:

- **`status == 'over_budget'`**: every incident is `closed`, but the merged raw spans exceed `max_bytes`. `spans` and `size` still report exactly what would have been published, so the caller can request a larger quota and retry. The destination is unchanged and no earlier, smaller disposition is substituted.
- **`status == 'evidence_incomplete'`**: at least one id is not `closed`. `incidents` maps each requested id to `missing` (no trusted `BEGIN`), `open` (the latest disposition never reached an `END` at a clean EOF) or `interrupted` (an unknown region cut an open disposition; a later orphan `END` cannot close it). `spans` is empty and `size` is zero; the destination is unchanged.
- **`status == 'written'`**: all ids were `closed` and the evidence was replaced atomically. `spans` are the merged source ranges concatenated into the file and `size` is their actual byte count.

`scan_coverage` is the standalone way to inspect what can testify before attempting any export; its unknown ranges are identical to the `unknown` field returned by an export. A fresh `BEGIN` always replaces the previous disposition for the same id, including an already completed one, and unknown bytes between two otherwise intact markers still force `interrupted` — paired markers alone never prove evidence.

## Sealed archive replica: `ArchiveReplica`

A sealed log has one local POSIX regular file, a read-only backup copy, and a block manifest of SHA-256 digests captured at sealing time. `ArchiveReplica` turns those three inputs into verified reads and interruptible repairs. Blocks are zero-based, aligned at `block_size` (4/8/16/32/64 KiB), and the last block may be short.

**Fallback reads are not repairs.** `read_at(offset, count)` verifies every *whole* block the request intersects against the sealing digest — damage past the requested slice still fails the block. When a local block mismatches, exactly one whole-block `read_backup(block_offset, block_length)` call is made; the backup block is verified against the same digest before any of its bytes are used. A missing callback, an `OSError`, a non-`bytes` result, a short/over-long read or a digest mismatch raises `ReplicaError(reason='block_unavailable', block=...)` and rejects the entire request; partial results are never returned. Fallback reads leave the committed local coverage untouched, so `local_damage()` keeps reporting the same ranges afterward.

**`repair` commits coverage.** `repair(blocks, *, before_commit=None)` ignores healthy blocks (no backup traffic, no hook), fetches each locally damaged block whole and in ascending order — each at most once, re-verified against the manifest rather than trusted from an earlier fallback read — and commits the whole batch atomically into the exclusive `workspace`. If one block is unavailable the batch is discarded and earlier batches stay intact. A committed repair survives disconnecting the backup, `close()`, and even a hard process exit between staging and commit: reopening recovers without contacting the backup, finishing a batch that passed its commit hook and rolling one back that did not. `local_damage()` uses only the local file plus committed repairs (never the backup), so its merged ranges can be handed straight to `scan_coverage`; the 256-interval input cap of that function does not truncate them.

```python
from tail import ArchiveReplica, ReplicaError, scan_coverage

def read_backup(block_offset, block_length):
    return backup_blob[block_offset:block_offset + block_length]

with ArchiveReplica(
        '/var/log/service.sealed',
        workspace='/var/lib/replica-work',
        size=len(backup_blob),
        block_size=64 * 1024,
        digests=block_digests,
        read_backup=read_backup) as replica:

    # Verified read: transparently falls back for damaged blocks, but does
    # not change local_damage().
    chunk = replica.read_at(4096, 256)

    # What storage must still fix, independent of the backup.
    damaged = replica.local_damage()
    trusted = scan_coverage(replica.read_at,
                            size=len(backup_blob), damaged=damaged)

    try:
        repaired = replica.repair((1, 2))
    except ReplicaError as error:
        if error.reason == 'block_unavailable':
            # Block error.block had no verifiable backup copy. Nothing in the
            # batch committed: fix the backup and retry the same call.
            repaired = replica.repair((1, 2))
        else:
            raise
```

Workspace usage stays within `block_size` times the union of every block ever repaired and the current batch's damaged blocks, plus 64 KiB of headroom — there is never a second whole-archive copy on the repair disk. `before_commit`, when given, runs once after all backup blocks are verified and staged but before the batch is visible; an exception propagates as-is and restores the pre-batch coverage, and the instance remains usable. Reentrant calls into the replica from the hook are rejected.

## Skewed-clock timeout correlation: `calibrate_clocks` and `correlate_timeouts`

Backend machines keep their own clocks. Each source has one fixed integer offset `delta` (local time plus `delta` is gateway time); a round-trip probe `(sent, received_local, replied_local, arrived)` constrains it to `sent - received_local <= delta <= arrived - replied_local`. `calibrate_clocks` intersects every probe of a source and returns its inclusive `(lo, hi)` offset interval. When no single offset satisfies a source's probes it raises `TraceError(reason='clock_inconsistent')` with the first inconsistent source name on `.source`; no partial calibration is returned.

`correlate_timeouts` takes a batch of `(ticket, request_id, gateway_ms)` timeouts, the calibrated bounds, and one `(count, get, gaps)` triple per backend. `get(index)` reads the `(request_id, local_ms, row_id)` record at a zero-based position from an immutable index ordered by `(request_id, local_ms, row_id)`; `gaps` lists local-time intervals the transport cannot vouch for. The lookup window is the closed gateway interval `[max(0, gateway_ms - lookback), gateway_ms]`. Every feasible integer offset combination is evaluated with the source's single shared offset, and the conclusions aggregate into three statuses:

- **`matched`**: every feasible combination confirms the same `(source name, row_id)` backend, returned as the third tuple element.
- **`no_backend`**: every combination has no candidate entry and no gap intersects the window — the request was provably not processed by any observed backend.
- **`unknown`**: anything else — different offset combinations pick different candidates, some combinations have no candidate, or a gap could hide a processing record. The backend is `None`.

A gap is only allowed to block a decision when its shifted interval actually intersects the window (no-candidate case) or the closed interval from the winning candidate's gateway time to the timeout (candidate case). An earlier same-source gap whose projected gateway range merely overlaps the candidate's range never blocks it, because one shared offset translates both and their order cannot swap.

```python
from tail import (
    TRACE_MATCHED, TRACE_NO_BACKEND, TRACE_UNKNOWN,
    TraceError, calibrate_clocks, correlate_timeouts,
)

# 1. Calibrate each backend clock from round-trip probes.
probes = {'alpha': [(100, 90, 95, 110), (100, 92, 94, 108)]}
try:
    bounds = calibrate_clocks(probes)          # {'alpha': (10, 14)}
except TraceError as error:
    assert error.reason == 'clock_inconsistent'
    raise

# 2. Backend index: ordered records, a position reader and known gaps.
records = [('req-7', 15, 'row-2')]
def get(index):
    return records[index]
sources = {'alpha': (len(records), get, ((200, 210),))}

# 3. Correlate a batch; tickets are unique within the batch.
results = correlate_timeouts(
    [('ticket-1', 'req-7', 30)], sources, bounds, lookback=20)
ticket, status, backend = results[0]
if status == TRACE_MATCHED:
    source_name, row_id = backend               # confirmed handler
elif status == TRACE_NO_BACKEND:
    pass                                        # provably not processed
else:  # TRACE_UNKNOWN
    pass                                        # observations insufficient

# 4. A backend that cannot be read, or serves an illegal entry, fails the
#    whole batch atomically with read_failed and the offending source; fix
#    the index and call again with the same arguments.
try:
    correlate_timeouts(timeouts, sources, bounds)
except TraceError as error:
    if error.reason == 'read_failed':
        repaired_sources = repair(error.source)
        correlate_timeouts(timeouts, repaired_sources, bounds)
```

The function never reads backend bodies, never mutates the caller's probes or indexes, and only touches index positions that could fall in a lookup window, so large indexes stay cheap: the measured three-source run (65,536 positions each, 1,024 timeouts) issues under 55,000 `get` calls against a 210,000 budget and adds under 0.5 MiB of peak RSS. `demo_trace.py` prints the calibration intervals, the matched-to-unknown flip caused by widening only one source's calibration, and the scale-run read/RSS numbers in Chinese.

The tests in `test_relay.py` cover out-of-order takeover with immediate source recycling, hard-exit reopen across real subprocesses (`relay_worker.py`), a `publish` that durably succeeds but loses its receipt (reopen must not republish), a `stage` receipt loss retried with the still-present source, idempotent re-handover, content `conflict`, incomplete/invalid sources, `retention_full` both before and after the front generation goes public while the caller sees the same `receiver_io`, the 8 MiB+64 KiB workspace byte budget with two near-4 MiB bodies, and the rule that a receiver-staged object with no relay takeover record is never published. `demo_relay.py` prints the actually visible generations after source recycling, the real `publish` calls across reopen, and the workspace occupancy in Chinese.

## Sealed-log archive relay: `ArchiveRelay`

`ArchiveRelay` sits between the log-producing service and a durable receiver. Once a writer has stopped, `retain(generation, path)` validates the sealed file with the same UTF-8 grammar and limits used by the forensics lane (4,096-byte physical lines, 16,384-byte events, at most 8,192 event headers, at least one complete event), keeps the bytes in the exclusive `workspace`, and stages the identical body with the receiver. It returns `(size, sha256)` — that return is the recycling permit: the caller may delete the source immediately, even when the generation is not public yet.

Generations are caller-assigned integers `0..31` and may arrive out of order. The receiver-side archive is exposed strictly from generation 0 upwards: `flush()` publishes the longest *consecutive* prefix whose every body is fully held by the receiver, and returns all currently visible generations as an ascending tuple. A missing next generation stops publication while later generations stay hidden. At most two unpublished generations occupy retention slots; a generation already public at the receiver occupies none, even if its publication receipt was previously lost. `retain` never publishes anything.

The receiver only needs four methods — `staged`, `stage`, `published`, `publish` — and may raise `OSError` from any of them. Every action is reconciled against the receiver's own durable state on the next call, so a `stage`/`publish` that took effect but whose receipt was lost is detected through `staged()`/`published()` and never issued again; re-publishing an already public generation is treated as a redundant external action and avoided. Obligations survive `close()` and a hard process exit because body files and the JSON state record are fsynced in the workspace before any receiver call; reopening reconciles and continues without the original source paths.

```python
from tail import ArchiveRelay, RelayError

# receiver implements staged/stage/published/publish; see
# relay_support.DirectoryReceiver for a local-directory reference double.
with ArchiveRelay(workspace, receiver) as relay:
    size, digest = relay.retain(generation, sealed_log_path)
    # permit in hand: the source file can be recycled now.
    visible = relay.flush()      # e.g. (0, 1); later generations stay hidden
```

Rejections carry a machine-readable cause on `RelayError.reason`: `invalid_log` (a malformed or incomplete sealed log), `conflict` (a generation re-handed over with different valid content; the archived body is preserved), `retention_full` (both unpublished slots occupied), `local_io` (workspace/source I/O failure) and `receiver_io` (any receiver failure). Illegal arguments raise `ValueError`.

### Retrying after `receiver_io` and `retention_full`

On a `receiver_io` failure the action may or may not have taken effect. Do not re-create the source: keep any source whose permit was not received and repeat the *same* call. The relay first queries `staged()`/`published()`, so an action that actually succeeded is recognised rather than repeated, and the retry either returns the same permit (`retain`) or continues the prefix (`flush`). Earlier permits and already public archives are never withdrawn.

```python
try:
    permit = relay.retain(generation, sealed_log_path)
except RelayError as error:
    if error.reason == 'receiver_io':
        # Keep the source (no permit yet) and repeat the identical request.
        permit = relay.retain(generation, sealed_log_path)
    else:
        raise

try:
    relay.flush()
except RelayError as error:
    if error.reason == 'receiver_io':
        relay.flush()   # lost receipts are reconciled; nothing is republished
```

`retention_full` is not an I/O failure: the two unpublished slots are genuinely occupied. Drain the prefix with `flush()` so the front generations become public and free their slots (retry with the loop above if the receiver is flaky), then repeat the rejected `retain` with the unchanged source. A same-body re-handover of an already retained generation always returns the same permit and never takes a new slot; different content raises `conflict` instead. The workspace keeps the total logical length of every new regular file — including unlinked-but-open files and staging temps — within 8 MiB plus 64 KiB, enough to hold one full body for each of the two slots.

## Range-readable seek archive: `build_seek_archive` and `read_seek_events`

A sealed log is rebuilt into one standalone archive body plus a JSON manifest. The builder parses the immutable source through a `read_at(offset, count)` callback whose requests are always in range, `1..65,536` bytes and exact-length `bytes`; cumulative requested source bytes never exceed `size` (1 byte..64 MiB). It inherits the full grammar contract (UTF-8 level headers, indented continuations, 4,096-byte physical lines, 16,384-byte events, 8,192 headers, at least one event, a trailing half line is invalid).

Each event's raw bytes are split at its header boundary into at most two pieces — the exact header physical line and the concatenated continuation lines. Identical pieces are stored once as content blocks (SHA-256 keyed), so repeated stacks and byte-identical events share block numbers while every event keeps its own zero-based ordinal and source `[start, end)` range. Blocks (`1..32 KiB`, at most 16,384) are appended to the body in block order; each manifest block carries `offset`, `size` and lowercase `sha256`, and every block is referenced by at least one event. The manifest carries no log content; the body is the only data file and is published by one atomic replace after the build completes — a bad log, source read failure or write failure raises `SeekArchiveError` with `reason` `invalid_log` / `read_failed` / `write_failed`, leaves any previous destination readable and removes staging bytes.

```python
import json, os, tempfile
from tail import build_seek_archive, read_seek_events

log = (b'INFO\tincident opened\n'
       b'  stack frame alpha\n'
       b'  stack frame beta\n'
       b'WARN\tsecond header\n'
       b'  stack frame alpha\n'
       b'  stack frame beta\n')

with tempfile.TemporaryDirectory() as tmp:
    body_path = os.path.join(tmp, 'seek.body')
    manifest = build_seek_archive(
        lambda o, c: log[o:o + c], body_path, size=len(log))

    # 清单经标准库 JSON 保存并重新载入后即可独立使用，源不必再可访问。
    manifest = json.loads(json.dumps(manifest))
    body = open(body_path, 'rb').read()

    def remote_read(offset, count):          # 对象存储的字节范围回调
        return body[offset:offset + count]

    # 1) 额度不足：按请求顺序做整块状预留；0 额度时全部 over_budget，
    #    且在任何远端请求之前就完成拒绝。
    batch = read_seek_events(manifest, remote_read, [0, 1], max_bytes=0)
    # ((0, 'over_budget', None), (1, 'over_budget', None))

    # 2) 额度足够：返回与源字节逐字节相同的事件，次序与请求一致。
    batch = read_seek_events(manifest, remote_read, [1, 0], max_bytes=1 << 20)
    for ordinal, status, data in batch:
        assert status == 'ok'
        assert data == log[manifest['events'][ordinal]['start']
                           :manifest['events'][ordinal]['end']]

    # 3) 远端某块损坏最后一个字节：依赖该块的已接纳事件 unavailable，
    #    不依赖它的事件仍 ok；修复远端后用同一清单和查询重试即可恢复。
    bid = manifest['events'][0]['blocks'][1]      # 事件 0 的堆栈块
    rec = manifest['blocks'][bid]
    damaged = bytearray(body)
    damaged[rec['offset'] + rec['size'] - 1] ^= 0xFF
    damaged = bytes(damaged)
    batch = read_seek_events(
        manifest, lambda o, c: damaged[o:o + c], [0, 1], max_bytes=1 << 20)
    # 事件 0 依赖被改坏的堆栈块 -> ('unavailable', None)；
    # 事件 1 引用同一份去重堆栈块 -> 同样 unavailable（本例两块共用）。
```

`read_seek_events(manifest, read_at, ordinals, *, max_bytes)` validates `ordinals` (1..64 distinct valid ordinals in priority order) and `max_bytes` (`0..4 MiB`) with `ValueError` before any remote call. Admission is decided entirely upfront: walking the request order, an event is admitted when the *not-yet-reserved* whole blocks it needs fit under `max_bytes` on top of the reserved total; an event that does not fit is `over_budget`, reserves nothing and does not block later events (a later event reusing an already reserved block only pays for its new blocks). Each reserved block is fetched exactly once as its full manifest `(offset, size)` and accepted only after exact `bytes` type, exact length and SHA-256 match. An `OSError`, malformed response or digest mismatch marks that block failed and makes every admitted event depending on it `unavailable`; independent admitted events are still assembled and returned. Decisions are never recomputed after fetch failures, and per-call caching means a repaired remote is picked up by a fresh call with the same manifest and query. The returned tuple contains `(ordinal, status, data)` in request order with statuses `ok` (exact event bytes), `over_budget` (`data=None`) or `unavailable` (`data=None`).

`demo_seek.py` walks the acceptance shape in Chinese: three groups of four events sharing a three-line stack (plus a byte-identical duplicate, a multibyte event and a header-only event), a quota sitting one byte below the next event's whole-block cost, the exact reserved ranges actually requested, shared-block single requests on retry, and corruption / short-read / `OSError` boundaries with recovery. `seek_scale_worker.py` builds the specified 32 MiB scene (1,024 groups × four 8 KiB events, 2,048-byte pseudo-random-filled lines): source reads equal 32 MiB in 512 × 64 KiB requests, the body is 14 MiB and the compact manifest about 0.73 MiB (total ≈ 46% of the source, under the 52% cap), build peak RSS delta is about 3–4 MiB (cap 24 MiB), and twelve scattered events fetch exactly their 24 selected whole blocks (96 KiB) with no unselected ranges. `test_seek.py` covers the full contract including the scale worker's budgets as a subprocess assertion.

## Running the examples

The synthetic demos use temporary files and real file generations. Python 3.9+ on POSIX with the standard library, no packages to install.

```sh
python3 -B -m unittest -v
python3 -B demo.py             # single-file Collector handoff
python3 -B demo_rotation.py    # RotationCollector lanes, seal refusal and release
python3 -I demo_evidence.py    # damaged-vs-lossless walkthrough, in Chinese
python3 -I measure_evidence.py # 48 MiB export: read budget and peak RSS
python3 -I demo_replica.py     # archive replica: verified reads, repair and crash recovery, in Chinese
python3 -I demo_trace.py       # clock calibration, timeout correlation and scale budgets, in Chinese
python3 -I demo_relay.py       # archive relay: source recycling, hard-exit reopen and workspace budget, in Chinese
python3 -I demo_seek.py        # seek archive: quota boundary, bad-block/short-read/OSError and 32 MiB scale, in Chinese
```

The acceptance tests in `test_rotation.py` cover rename/unlink handoff, hard-link duplicate detection, atomic failed scans, cross-lane retention and a measured ~48 MiB backlog (peak RSS delta, descriptor count and temporary-data volume are printed). The tests in `test_evidence.py` cover damaged-vs-lossless coverage, resynchronisation across gaps, all four incident dispositions, quota and retry semantics, temporary-file cleanup and the read/RSS budgets on a ~48 MiB snapshot. The tests in `test_replica.py` cover whole-block verification past the requested slice, every backup failure mode, atomic multi-block repair, `before_commit` rollback, and hard-exit recovery across real subprocesses (`replica_worker.py`) on a ~24 MiB archive, including the workspace byte budget. The tests in `test_trace.py` cover probe intersection and contradiction reporting, an independent brute-force oracle over every feasible offset combination (including same-time tie-breaking, closed window/gap endpoints, the stable same-source-gap match and the calibration-driven flip), `read_failed` atomicity and retry, plus the three-source 65,536-position scale run with its 210,000-read and 12 MiB RSS budgets. The tests in `test_seek.py` cover the seek-archive manifest contract and JSON reopen, every original byte including the duplicate and multibyte events, shuffled batches, the upfront whole-block quota decision and the one-byte boundary, per-block single requests with shared blocks, corruption/short-read/`OSError` availability boundaries and recovery, build error reasons with destination preservation and temp cleanup, argument validation before any request, and the 32 MiB scale worker's 52% storage, exact source-read and 24 MiB RSS budgets.
