"""Fixed local process fixture."""

import os
import signal
import sys
import time


mode = sys.argv[1]
if mode == "streams":
    os.write(1, b"out")
    os.write(2, b"err")
elif mode == "bytes":
    sys.stdout.buffer.write(b"x" * int(sys.argv[2]))
elif mode == "exit":
    sys.exit(13)
elif mode == "force":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.write(1, b"ready")
    time.sleep(5)
elif mode == "descendant":
    if os.fork() == 0:
        time.sleep(5)
        os._exit(0)
    os._exit(0)
