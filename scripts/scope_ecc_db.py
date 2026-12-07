#!/usr/bin/env python3
"""Safely snapshot a live ECC2 SQLite WAL database into a project-scoped read-only DB."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sqlite3
import tempfile


def scope_ecc_sqlite(
    source_db: Path,
    dest_db: Path,
    allowed_patterns: list[str],
) -> int:
    """Back up source_db using SQLite online backup API, filter to allowed_patterns, and atomically rename."""
    dest_db.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest_db.name}.", dir=str(dest_db.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)

    try:
        src = sqlite3.connect(f"file:{source_db}?mode=ro", uri=True, timeout=5.0)
        dst = sqlite3.connect(str(tmp_path), timeout=5.0)
        try:
            src.backup(dst)
        finally:
            src.close()

        tables = {r[0] for r in dst.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "sessions" in tables:
            cols = [r[1] for r in dst.execute("PRAGMA table_info(sessions)").fetchall()]
            searchable = [
                c for c in ("id", "task", "project", "working_dir", "worktree_path", "worktree_branch")
                if c in cols
            ]
            if searchable and allowed_patterns:
                clauses = []
                params: list[str] = []
                for pat in allowed_patterns:
                    like_pat = f"%{pat.lower()}%"
                    for col in searchable:
                        clauses.append(f"LOWER(COALESCE({col}, '')) LIKE ?")
                        params.append(like_pat)
                where_sql = " OR ".join(clauses)
                dst.execute(f"DELETE FROM sessions WHERE NOT ({where_sql})", params)
            else:
                dst.execute("DELETE FROM sessions")
            kept = dst.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        else:
            kept = 0

        dst.commit()
        dst.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        dst.close()
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest_db)
        return int(kept)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Create srif-scoped ECC2 SQLite DB")
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    parser.add_argument("--pattern", action="append", default=["srif_vio", "srif-observability"])
    args = parser.parse_args()
    kept = scope_ecc_sqlite(args.source, args.dest, args.pattern)
    print(f"Scoped ECC2 DB written to {args.dest} ({kept} sessions kept)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
