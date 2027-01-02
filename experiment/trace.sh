#!/bin/bash
# Which system calls does the sandbox process use after it has given up its rights? (os.getppid() marks the moment)
cd "$(dirname "$0")"
echo '(version 1)(allow default)' > /tmp/open.sb
cat > /tmp/trace.d <<'D'
syscall::getppid:entry { armed[pid] = 1; }
syscall:::entry /armed[pid]/ { @unix[probefunc] = count(); }
syscall:::return /armed[pid] && errno != 0/ { @failed[probefunc, errno] = count(); }
mach_trap:::entry /armed[pid]/ { @mach[probefunc] = count(); }
tick-25s { exit(0); }
D
sudo dtrace -q -s /tmp/trace.d -o /tmp/trace.txt > /dev/null 2>/tmp/trace.err < /dev/null &
sleep 10
python -u -c "
import sys; sys.path[:0] = ['.']
from workload import under
print(under('/tmp/open.sb', verbose=True))
"
sleep 18; cat /tmp/trace.err; sort -k2 /tmp/trace.txt | head -150
