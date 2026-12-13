#!/usr/bin/env python3
"""Read an examiner-selected, recovered Chromium History database without writes.

No networking, browser launch or extension loading. A partial image may not
contain a valid database; immutable mode intentionally ignores WAL updates.
"""

import argparse
import datetime as dt
import hashlib
import json
import sqlite3
import sys
from pathlib import Path


def stamp(value):
    try:
        return (
            dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=int(value))
        ).isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


def inspect(path, limit):
    path = path.expanduser().resolve(strict=True)
    if not path.is_file():
        raise ValueError("Provide a regular recovered History file.")
    before = path.stat()
    digest = hashlib.sha256()
    with path.open("rb") as f:
        if f.read(16) != b"SQLite format 3\0":
            raise ValueError("Not a complete SQLite header; preserve as a fragment.")
        f.seek(0)
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    c = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    c.execute("PRAGMA query_only=ON")
    c.execute("PRAGMA trusted_schema=OFF")
    try:
        c.enable_load_extension(False)
    except AttributeError:
        pass
    # Keep corrupt or adversarial inputs from consuming unlimited query work.
    budget = [0]

    def progress():
        budget[0] += 1
        return budget[0] > 20000

    c.set_progress_handler(progress, 1000)
    try:
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        result = {
            "artifact": str(path),
            "sha256": digest.hexdigest(),
            "mode": "read-only immutable; WAL excluded",
            "tables": sorted(tables),
            "limit_per_query": limit,
            "coverage_warning": "Recovered pages or WAL may be absent. Latest returned event is not proof of the absolute last user action.",
        }
        if {"urls", "visits"} <= tables:
            result["recent_visits"] = [
                {"visit_time_raw": t, "visit_time_utc": stamp(t), "url": u, "title": title}
                for t, u, title in c.execute(
                    "SELECT v.visit_time,u.url,u.title FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.visit_time DESC LIMIT ?",
                    (limit,),
                )
            ]
        if {"keyword_search_terms", "urls"} <= tables:
            result["search_terms"] = [
                {
                    "term": term,
                    "url": u,
                    "url_last_visit_time_raw": t,
                    "url_last_visit_time_utc": stamp(t),
                    "note": "This is the URL last-visit timestamp, not an independent timestamp stored on the keyword row.",
                }
                for term, u, t in c.execute(
                    "SELECT k.term,u.url,u.last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id=k.url_id ORDER BY u.last_visit_time DESC LIMIT ?",
                    (limit,),
                )
            ]
        if path.stat().st_size != before.st_size or path.stat().st_mtime_ns != before.st_mtime_ns:
            raise ValueError("Artifact changed during reading; results unverified.")
        return result
    finally:
        c.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    if not 1 <= args.limit <= 500:
        parser.error("--limit must be 1..500")
    try:
        result = inspect(args.artifact, args.limit)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(
            json.dumps(
                {
                    "success": False,
                    "error": str(exc),
                    "note": "No negative forensic conclusion follows from a parser failure.",
                },
                indent=2,
            )
        )
        return 1
    print(json.dumps({"success": True, **result}, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
