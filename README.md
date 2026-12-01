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

## Running the examples

The synthetic demos use temporary files and real file generations. Python 3.9+ on POSIX with the standard library, no packages to install.

```sh
python3 -B -m unittest -v
python3 -B demo.py             # single-file Collector handoff
python3 -B demo_rotation.py    # RotationCollector lanes, seal refusal and release
python3 -I demo_evidence.py    # damaged-vs-lossless walkthrough, in Chinese
python3 -I measure_evidence.py # 48 MiB export: read budget and peak RSS
```

The acceptance tests in `test_rotation.py` cover rename/unlink handoff, hard-link duplicate detection, atomic failed scans, cross-lane retention and a measured ~48 MiB backlog (peak RSS delta, descriptor count and temporary-data volume are printed). The tests in `test_evidence.py` cover damaged-vs-lossless coverage, resynchronisation across gaps, all four incident dispositions, quota and retry semantics, temporary-file cleanup and the read/RSS budgets on a ~48 MiB snapshot.
