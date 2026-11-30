#!/usr/bin/env python3
"""Entry point: launches the tkinter UI."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from app.ui import main

if __name__ == "__main__":
    main()
