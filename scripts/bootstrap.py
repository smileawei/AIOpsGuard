"""Run inside an isolated setup container or a project virtual environment."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ops import runtime as rt

if __name__ == "__main__":
    os.umask(0o077)
    rt.initialize(rt.root())
    print("OpsGuard runtime ready")
