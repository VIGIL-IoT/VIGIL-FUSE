from __future__ import annotations

import sys

from manage_field_ratification_workbench import main


if __name__ == "__main__":
    raise SystemExit(main(["record", *sys.argv[1:]]))
