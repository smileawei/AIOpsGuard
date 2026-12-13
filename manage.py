#!/usr/bin/env python3
import os
import sys
import tempfile
from pathlib import Path


def main():
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "panel.settings")
    os.umask(0o077)
    from django.core.management import execute_from_command_line

    if sys.argv[1:2] == ["test"]:
        from ops import runtime

        with tempfile.TemporaryDirectory() as tmp:
            runtime.initialize(Path(tmp))
            os.environ.update(OPSGUARD_HOME=tmp, OPSGUARD_SECRETS=tmp + "/secrets")
            if not any(not arg.startswith("-") for arg in sys.argv[2:]):
                sys.argv.append("tests")
            execute_from_command_line(sys.argv)
    else:
        execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()
