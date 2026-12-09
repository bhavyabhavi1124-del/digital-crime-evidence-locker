"""Idempotently initialize initial ChainOfCustody entries for pre-Phase 5 evidence."""

import os
from pathlib import Path
import sys

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from app import create_app  # noqa: E402
from app.services.custody_service import (  # noqa: E402
    backfill_initial_custody_for_existing_evidence,
)


def main() -> int:
    env_name = os.environ.get("FLASK_ENV", "development")
    app = create_app(env_name)
    with app.app_context():
        summary = backfill_initial_custody_for_existing_evidence()
        print(
            "Custody backfill completed:",
            f"initialized={summary['initialized_evidence']},",
            f"collected_created={summary['collected_events_created']},",
            f"skipped={summary['skipped_already_initialized']}",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
