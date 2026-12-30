"""Read-only exam filter. The URL identifies a time window, not an access grant."""
from datetime import UTC, datetime

from flask import abort, request


def new_window():
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def window_start():
    values = request.args.getlist("exam")
    if not values:
        return None
    if len(values) != 1:
        abort(400)
    try:
        start = datetime.fromisoformat(values[0])
        if (start.tzinfo is None or start > datetime.now(UTC)
                or start.isoformat(timespec="milliseconds").replace("+00:00", "Z") != values[0]
                or not values[0].endswith("Z")):
            abort(400)
    except ValueError:
        abort(400)
    return start


def accepted_since(store, scan_id, start):
    # An update, retry or recovery of a historical scan cannot start a new scan.
    events = store.events(scan_id, after_sequence=0, limit=1)
    if not events:
        return False
    first = events[0]
    if first.scan_id != scan_id or first.sequence != 1 or first.event_type != "scan.accepted":
        return False
    try:
        accepted = datetime.fromisoformat(first.timestamp_utc)
    except (TypeError, ValueError):
        return False
    return accepted.tzinfo is not None and start < accepted <= datetime.now(UTC)


def eligible_snapshot(store, item, start):
    # Avoid opening every historical journal on each poll. A recent update
    # alone never qualifies a record, even when a previous scan is recovered.
    try:
        updated = datetime.fromisoformat(item.get("updated_at"))
    except (TypeError, ValueError):
        return False
    return bool(updated.tzinfo and updated > start and accepted_since(store, item["scan_id"], start))
