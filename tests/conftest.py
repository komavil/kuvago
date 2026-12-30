# SPDX-License-Identifier: AGPL-3.0-or-later
import os
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
sys.path.insert(0, str(ICI.parent / "backend"))
sys.path.insert(0, str(ICI))
os.environ.setdefault("KUVAGO_DONNEES_TEST", "1")
