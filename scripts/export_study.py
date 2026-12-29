"""Export PhishGuard evaluation metrics on UCI PhiUSIIL to docs/evaluation.json."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analysisapp.dataset import FEATURE_NAMES, load_metadata
from analysisapp.ml import study

root = Path(__file__).resolve().parents[1]
_, name, metrics, counts, _ = study()
meta = load_metadata()
payload = {
    "dataset": meta["name"],
    "source_url": meta["source_url"],
    "license": meta["license"],
    "selected_model": name,
    "features": FEATURE_NAMES,
    "counts": counts,
    "metrics": metrics,
}
(root / "docs" / "evaluation.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
print("Exported PhishGuard evaluation.json -> selected:", name)
