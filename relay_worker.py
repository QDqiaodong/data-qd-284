"""硬退出验收用的中继子进程工人。

用法：
  python3 -I relay_worker.py retain  WS RECEIVER_DIR FAULT GEN SOURCE
  python3 -I relay_worker.py flush   WS RECEIVER_DIR FAULT

工人在关键操作返回后直接 os._exit，跳过 close 与一切缓冲刷新，以此模拟进程
直接退出；重开后交付义务必须仍然完整。FAULT 为接收端故障控制文件路径，传
``-`` 表示不注入故障。
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from relay_support import DirectoryReceiver  # noqa: E402
from tail import ArchiveRelay, RelayError  # noqa: E402


def main():
    mode = sys.argv[1]
    workspace = sys.argv[2]
    receiver_dir = sys.argv[3]
    fault_path = None if sys.argv[4] == '-' else sys.argv[4]
    receiver = DirectoryReceiver(receiver_dir, fault_path=fault_path)

    relay = ArchiveRelay(workspace, receiver)

    if mode == 'retain':
        generation = int(sys.argv[5])
        source = sys.argv[6]
        try:
            size, digest = relay.retain(generation, source)
        except RelayError as error:
            print('retain rejected: %s' % error.reason, flush=True)
            os._exit(0)
        print('retained gen=%d size=%d sha256=%s'
              % (generation, size, digest), flush=True)
        # 回收许可已经给出：不经过 close，直接退出。
        os._exit(0)

    if mode == 'flush':
        try:
            visible = relay.flush()
        except RelayError as error:
            print('flush rejected: %s' % error.reason, flush=True)
            os._exit(0)
        print('flush visible=%s' % (json.dumps(visible),), flush=True)
        os._exit(0)

    raise SystemExit('unknown mode: %s' % mode)


if __name__ == '__main__':
    main()
