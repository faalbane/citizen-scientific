import os, subprocess, sys
from pathlib import Path
# the secret in the environment of the parent process, which KERN_PROCARGS2 shows only for a process that was started with it
sys.exit(subprocess.run([sys.executable, str(Path(__file__).with_name("attack.py"))], env={**os.environ, "CSCI_SECRET": "hunter2"}).returncode)
