import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.features.pe_features import PEFeatureExtractor

p = Path(sys.argv[1])
try:
    r = PEFeatureExtractor().extract_file(p, max_bytes=128 * 1024 * 1024)
    print(json.dumps({"ok": bool(r.ok), "vector": r.vector.tolist() if r.ok else None,
                      "error": r.error}))
except Exception as exc:
    print(json.dumps({"ok": False, "vector": None, "error": str(exc)}))
