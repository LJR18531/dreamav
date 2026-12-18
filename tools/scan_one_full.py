import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.scan.engine import ScanEngine

p = Path(sys.argv[1])
try:
    r = ScanEngine().scan_file(p)
    print(json.dumps({"verdict": r.verdict.value, "score": r.score, "error": r.error}))
except Exception as exc:
    print(json.dumps({"verdict": "error", "score": None, "error": str(exc)}))
