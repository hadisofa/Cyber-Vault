import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
from uuid import uuid4


DATA_DIRECTORY = Path(__file__).resolve().parents[1] / "data"
HISTORY_FILE = DATA_DIRECTORY / "history.json"
MAX_HISTORY_ITEMS = 500


class HistoryStoreError(RuntimeError):
    """Raised when the local activity history cannot be read or written."""


def _write_history(records: List[Dict[str, Any]]) -> None:
    DATA_DIRECTORY.mkdir(parents=True, exist_ok=True)
    temporary_file = HISTORY_FILE.with_suffix(".tmp")
    try:
        temporary_file.write_text(
            json.dumps(records, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(temporary_file, HISTORY_FILE)
    except OSError as error:
        raise HistoryStoreError(f"Riwayat gagal disimpan: {error}") from error


def get_history() -> List[Dict[str, Any]]:
    """Read history stored locally without swallowing file or JSON errors."""
    if not HISTORY_FILE.exists():
        return []
    try:
        records = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise HistoryStoreError(f"Riwayat tidak dapat dibaca: {error}") from error
    if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
        raise HistoryStoreError("Format file riwayat tidak valid.")
    return records


def record_activity(filename: str, action: str, status: str) -> None:
    """Add an activity record; keys and file contents are never stored."""
    if action not in {"Enkripsi", "Dekripsi"}:
        raise ValueError("Jenis aktivitas tidak dikenal.")
    if status not in {"Berhasil", "Gagal"}:
        raise ValueError("Status aktivitas tidak dikenal.")

    records = get_history()
    records.insert(
        0,
        {
            "id": str(uuid4()),
            "waktu": datetime.now().astimezone().isoformat(timespec="seconds"),
            "nama_file": filename,
            "aktivitas": action,
            "status": status,
        },
    )
    _write_history(records[:MAX_HISTORY_ITEMS])


def clear_history() -> None:
    """Remove all local activity records."""
    _write_history([])
