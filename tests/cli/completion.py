"""用独立伪终端驱动实际 CLI，观察按键、回车及草稿的边界。"""

import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time
from fcntl import ioctl

cli, state = sys.argv[1:]
master, slave = pty.openpty()
try:
    ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
    original = termios.tcgetattr(slave)
    shell = subprocess.Popen(
        [cli, "--state-dir", state, "shell"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env={**os.environ, "TERM": "xterm-256color"},
    )
    try:
        pending = bytearray()

        def expect(marker):
            end = time.monotonic() + 4
            while marker not in pending:
                ready = select.select([master], [], [], max(0, end - time.monotonic()))[
                    0
                ]
                assert ready, (marker, bytes(pending))
                pending.extend(os.read(master, 16384))
            del pending[: pending.index(marker) + len(marker)]

        def enter(keys, mode, output=None):
            os.write(master, keys + b"\r")
            # Tab 回显也会重绘提示符；先等回车换行，再等待执行结果和下一轮输入。
            expect(b"\n")
            if output:
                expect(output)
            expect(mode)

        root, config = b"router> ", b"router(config)> "
        expect(root)
        os.write(master, b"con\t")
        expect(b"configure")
        expect(b"confirm")
        # 有多个候选时选项只显示在终端；Ctrl-U 清掉正在编辑的词。
        enter(b"\x15configu\t", config)
        enter(b"se\trou\tsta\t198.51.100.0/24 met\t50 de\twan0", config)
        enter(
            b"compar\t",
            config,
            b"+ set routing static 198.51.100.0/24 metric 50 dev wan0",
        )
        os.write(master, b"discard\x03")
        expect(config)
        enter(b"compare", config, b"+ set routing static")
        enter(b"disc\t", config)
        enter(b"exit", root)
        os.write(master, b"exi\t")
        expect(b"router> exit ")
        assert shell.poll() is None
        os.write(master, b"\r")
        # macOS 行编辑器用 TCSADRAIN 恢复终端，父进程须读完回显再等待子进程退出。
        expect(b"\n")
        assert shell.wait(timeout=4) == 0
        restored = termios.tcgetattr(slave)
        # macOS 返回规范模式时可设置内核管理的 PENDIN（待处理输入）。
        for attrs in (restored, original):
            attrs[3] &= ~getattr(termios, "PENDIN", 0)
        assert restored == original
    finally:
        if shell.poll() is None:
            shell.kill()
            shell.wait()
finally:
    os.close(slave)
    os.close(master)
