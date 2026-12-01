"""Emit one admitted inert test transcript. No input files or sockets."""
import base64
import os
import signal
import sys
import time

if sys.argv[1:] == ["overflow"]:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.write(1, b"overflow")
    time.sleep(3)
    raise SystemExit(0)

sys.stdout.buffer.write(base64.b64decode(sys.argv[1], validate=True))
sys.stderr.buffer.write(base64.b64decode(sys.argv[2], validate=True))
raise SystemExit(int(sys.argv[3]))
