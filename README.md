# Multiline log intake through rotation

`Collector.poll` reads new UTF-8 bytes from an application log and returns structured events. Headers start with `INFO`, `WARN` or `ERROR`, followed by a tab and text. A whitespace-prefixed line belongs to the preceding event. Newlines delimit input, and a partial last line stays pending. The collector holds the open descriptor for the old generation even after rename so it can finish reading continuations from the old producer.

After the application seals the old writer and the caller drains complete lines, `rotate` verifies a replacement inode and emits the last pending event from the old file. It refuses to switch with unread old bytes. Events carry their generation. Malformed lines and byte-limit errors fail the poll without advancing the parser cursor. The single-reader baseline expects trusted, append-only regular files, a rename followed by a replacement, and an explicit handoff. It keeps cursor and partial event state in memory. Copy-truncation and catching multiple rotations that occur before handoff are outside this contract.

The synthetic demo uses temporary files and two real file generations. It first refuses early handoff, then emits `timeout` with `  at backend.read` under generation 0 and `new file` under generation 1.

Python 3.9+ on POSIX with the standard library. No packages to install.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```
