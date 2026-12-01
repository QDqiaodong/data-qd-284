"""Subprocess worker for hard-exit repair scenarios.

Run with ``python3 -I replica_worker.py MODE MANIFEST LOCAL WORKSPACE BLOCKS``
where MODE is ``crash-before-commit`` (exit inside the before_commit hook,
skipping context cleanup) or ``exit-after-commit`` (exit immediately once
repair returns). The manifest is a JSON file written by the test/demo driver
and holds the sealed archive bytes and its block digest list.
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tail import ArchiveReplica, ReplicaError  # noqa: E402


def main():
    mode = sys.argv[1]
    manifest_path = sys.argv[2]
    local_path = sys.argv[3]
    workspace = sys.argv[4]
    blocks = tuple(int(part) for part in sys.argv[5:])

    with open(manifest_path, 'r', encoding='utf-8') as handle:
        manifest = json.load(handle)
    blob = base64.b64decode(manifest['blob'])
    block_size = manifest['block_size']
    digests = tuple(manifest['digests'])
    size = len(blob)

    def read_backup(block_offset, block_length):
        block = block_offset // block_size
        start = block * block_size
        return blob[start:start + block_length]

    replica = ArchiveReplica(
        local_path, workspace=workspace, size=size,
        block_size=block_size, digests=digests, read_backup=read_backup)

    if mode == 'crash-before-commit':
        def before_commit():
            # Deliberate hard exit: no __exit__, no finally, no atexit.
            os._exit(0)

        try:
            replica.repair(blocks, before_commit=before_commit)
        except ReplicaError as error:
            print('worker repair rejected: %s block=%s'
                  % (error.reason, error.block), flush=True)
        os._exit(0)

    if mode == 'exit-after-commit':
        repaired = replica.repair(blocks)
        # flush=True because os._exit below skips normal buffer flushing.
        print('worker repaired blocks=%s' % (repaired,), flush=True)
        # Exit without close() to prove commit durability, not cleanup order.
        os._exit(0)

    if mode == 'crash-mid-rename':
        # Stage the batch through the commit hook, publish the commit
        # marker, perform only the first rename, then hard-exit: recovery on
        # the next open must finish the rest without the backup.
        damaged = list(blocks)
        for block in damaged:
            start = block * block_size
            data = read_backup(start, min(block_size, size - start))
            replica._stage_block(block, data)
        replica._write_batch_record(replica._pending_path, damaged)
        replica._write_batch_record(replica._commit_path, damaged)
        first = damaged[0]
        os.replace(os.path.join(workspace, 'staging', str(first)),
                   os.path.join(workspace, 'repairs', str(first)))
        print('worker renamed block %s then exited' % first, flush=True)
        os._exit(0)

    raise SystemExit('unknown mode: %s' % mode)


if __name__ == '__main__':
    main()
