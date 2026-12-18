"""Repository locations used by the evaluation scripts (all derived from this file's location)."""

from pathlib import Path

EVALUATION_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = EVALUATION_DIR.parent

DATA_DIR = EVALUATION_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
DATASETS_DIR = DATA_DIR / "datasets"
MANIFEST_PATH = DATA_DIR / "MANIFEST.json"
PREPARE_REPORT_PATH = DATA_DIR / "prepare-report.json"
RESULTS_DIR = EVALUATION_DIR / "results"

EXTENSION_DATA_DIR = REPO_ROOT / "extension" / "data"
PSL_PATH = EXTENSION_DATA_DIR / "public_suffix_list.dat"
TLDS_PATH = EXTENSION_DATA_DIR / "tlds.json"
MODEL_PATH = EXTENSION_DATA_DIR / "domain-model.json"

PARITY_FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "domain-model-parity.json"
