"""Minimal end-to-end demonstration of RotationCollector.

Shows, with real files:
  * an alert delivered from a new generation while audit is blocked behind
    an unsealed older generation;
  * a seal refused with ``unread_bytes`` and how the caller finishes the
    half line and retries;
  * two lanes acknowledging at different paces and the retention slot only
    being released once both lanes are done.
"""
from pathlib import Path
from tempfile import TemporaryDirectory

from tail import RotationCollector, RotationError


def main():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        workspace = root / 'workspace'
        workspace.mkdir()
        active = root / 'service.log'
        active.write_bytes(b'INFO\tboot\nERROR\ttimeout\n')

        with RotationCollector(workspace) as collector:
            generation = collector.attach(active)
            collector.scan(generation)

            # Rotate: rename and unlink the old path, install a new file.
            archived = root / 'service.log.1'
            active.rename(archived)
            old_writer = open(archived, 'ab')
            archived.unlink()
            active.write_bytes(b'ERROR\tboom\nINFO\tready\n')
            new_generation = collector.attach(active)
            collector.scan(new_generation)

            # Alerts jump over the unsealed old generation; audit cannot.
            alert_token, alert_records = collector.read('alert')
            print('alert before seal:', alert_records)
            audit_token, audit_records = collector.read('audit')
            print('audit before seal:', audit_records)
            print('audit blocked at generation:',
                  collector.retained_generations)

            # The old writer still has a half stack frame: sealing is refused.
            old_writer.write(b'  at frame.part')
            old_writer.flush()
            try:
                collector.seal(generation)
            except RotationError as error:
                print('seal refused:', error.reason)

            # Caller completes the line, drains it, then the seal succeeds.
            old_writer.write(b'ial\n')
            old_writer.close()
            collector.scan(generation)
            committed = collector.seal(generation)
            print('seal committed tail events:', committed)

            # A new registration is blocked while either lane still owes data.
            collector.ack('alert', alert_token)
            collector.ack('audit', audit_token)
            timeout_token, timeout_records = collector.read('alert')
            print('alert after seal:', timeout_records)
            next_audit_token, next_audit = collector.read('audit')
            collector.ack('audit', next_audit_token)
            print('retained while alert lags:', collector.retained_generations)
            spare = root / 'spare.log'
            spare.write_bytes(b'INFO\tspare\n')
            try:
                collector.attach(spare)
            except RotationError as error:
                print('attach refused:', error.reason)

            # Once the alert lane also acks, the slot frees immediately.
            collector.ack('alert', timeout_token)
            print('retained after both acks:', collector.retained_generations)
            print('next attach generation:', collector.attach(spare))

        print('workspace after exit:', sorted(p.name for p in workspace.iterdir()))


if __name__ == '__main__':
    main()
