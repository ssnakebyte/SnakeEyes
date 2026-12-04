"""Imported first by every test module: isolates the database and puts the project on sys.path."""
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("SNAKEEYES_DATA", tempfile.mkdtemp(prefix="snakeeyes_test_"))
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
