"""Test/demo helpers for the sealed archive replica scenarios."""
import os


class RecordingBackup:
    """In-memory read-only backup that records every whole-block request."""

    def __init__(self, blob, block_size, *, fail_blocks=(), corrupt_blocks=()):
        self._blob = blob
        self._block_size = block_size
        self.fail_blocks = set(fail_blocks)
        self.corrupt_blocks = set(corrupt_blocks)
        self.requests = []

    def __call__(self, block_offset, block_length):
        block = block_offset // self._block_size
        self.requests.append((block_offset, block_length))
        if block in self.fail_blocks:
            raise OSError('backup cannot serve block %d' % block)
        start = block * self._block_size
        data = self._blob[start:start + block_length]
        if block in self.corrupt_blocks:
            # Same length, different archive version: the digest must reject it.
            flipped = bytes((data[0] ^ 0xFF,)) + data[1:]
            return flipped
        return data

    @property
    def requested_blocks(self):
        return tuple(offset // self._block_size
                     for offset, _length in self.requests)


def workspace_logical_bytes(workspace):
    """Sum the logical length of every regular file under *workspace*.

    Unlinked open files cannot appear here because the measurements are taken
    between process boundaries; all replica work files live in this tree.
    """
    total = 0
    for root, _dirs, files in os.walk(workspace):
        for name in files:
            total += os.lstat(os.path.join(root, name)).st_size
    return total
