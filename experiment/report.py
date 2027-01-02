"""report.py NAME FILES: say everything in a few annotations, which can be read through api.github.com, compressed and in pieces."""
import base64
import lzma
import sys
from pathlib import Path

label = sys.argv[1]
data = b"".join(b"\n===== " + Path(name).name.encode() + b"\n" + Path(name).read_bytes() for name in sys.argv[2:] if Path(name).exists())
coded = base64.b64encode(lzma.compress(data, preset=9)).decode()
pieces = [coded[at : at + 4000] for at in range(0, len(coded), 4000)][:20]
for number, piece in enumerate(pieces):
    print(f"::{['notice', 'warning'][number // 10]} title={label} piece {number:02} of {len(pieces)}::{piece}")
