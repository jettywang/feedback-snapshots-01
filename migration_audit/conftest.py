"""让 migration_audit 目录在 pytest 下可导入 auditkit 包。"""
import sys
from pathlib import Path

KIT_DIR = Path(__file__).resolve().parent
if str(KIT_DIR) not in sys.path:
    sys.path.insert(0, str(KIT_DIR))
