# Author: Redha Ferdi | Brand: pinkred | 2026
"""Offline SOC detection and reporting for synthetic JSONL events."""
import argparse
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import sqlite3

KINDS = {"auth_failure", "auth_success", "privileged_group_add", "network_transfer"}
MIB = 1024 * 1024


@dataclass(frozen=True)
class Event:
    id: str
    timestamp: str
    kind: str
    actor: str
    host: str
    source_ip: str
    destination: str = ""
    destination_zone: str = ""
    bytes_out: int = 0

    @property
    def time(self):
        return datetime.fromisoformat(self.timestamp.replace("Z", "+00:00"))

    @property
    def key(self):
        return (self.actor, self.host, self.source_ip)


def nonempty(obj, key):
    value = obj[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a non-empty string")
    return value


def parse_event(obj):
    if not isinstance(obj, dict):
        raise ValueError("event must be an object")
    stamp = datetime.fromisoformat(nonempty(obj, "timestamp").replace("Z", "+00:00"))
    if stamp.tzinfo is None or stamp.utcoffset() is None:
        raise ValueError("timestamp must include timezone")
    timestamp = stamp.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    kind = nonempty(obj, "kind")
    if kind not in KINDS:
        raise ValueError("unsupported event kind")
    source = str(ipaddress.ip_address(nonempty(obj, "source_ip")))
    sent = obj.get("bytes_out", 0)
    if type(sent) is not int or not 0 <= sent <= (2**63 - 1):
        raise ValueError("bytes_out must be a non-negative 64-bit integer")
    destination = obj.get("destination", "")
    zone = obj.get("destination_zone", "")
    if not isinstance(destination, str) or not isinstance(zone, str):
        raise ValueError("destination and zone must be strings")
    if kind == "network_transfer" and (not destination or zone not in {"internal", "external"}):
        raise ValueError("network_transfer requires destination and zone")
    return Event(nonempty(obj, "id"), timestamp, kind, nonempty(obj, "actor"),
                 nonempty(obj, "host"), source, destination, zone, sent)


def load_events(path):
    events = []
    seen = set()
    with Path(path).open(encoding="utf-8") as file:
        for i, line in enumerate(file, 1):
            if not line.strip():
                continue
            try:
                evt = parse_event(json.loads(line))
                if evt.id in seen:
                    raise ValueError("duplicate event ID")
                seen.add(evt.id)
                events.append(evt)
            except (TypeError, KeyError, ValueError, OverflowError) as exc:
                raise ValueError(f"line {i}: {exc}") from exc
    return sorted(events, key=lambda evt: (evt.time, evt.id))


def detect(events):
    failures = defaultdict(deque)
    last_burst = {}
    transfers = defaultdict(deque)
    transfer_totals = defaultdict(int)
    last_alert = {}
    alerts = []

    def emit(rule, severity, event, evidence, group, cooldown, detail):
        key = (rule, group)
        if key in last_alert and event.time - last_alert[key] < cooldown:
            return False
        last_alert[key] = event.time
        alerts.append({
            "alert_id": f"A{len(alerts)+1:03d}", "rule": rule, "severity": severity,
            "timestamp": event.timestamp, "actor": event.actor, "host": event.host,
            "source_ip": event.source_ip, "evidence_ids": [e.id for e in evidence],
            "detail": detail,
        })
        return True

    for event in sorted(events, key=lambda evt: (evt.time, evt.id)):
        key = event.key
        if event.kind == "auth_failure":
            q = failures[key]
            while q and event.time - q[0].time > timedelta(minutes=5):
                q.popleft()
            if len(q) >= 5:
                # The last five failures provide sufficient threshold evidence.
                q.popleft()
            q.append(event)
            if len(q) == 5:
                evidence = list(q)
                last_burst[key] = (event.time, evidence)
                emit("D001", "medium", event, evidence, key, timedelta(minutes=5),
                     "Five failures in five minutes; investigate authentication context.")
        elif event.kind == "auth_success":
            burst = last_burst.get(key)
            if burst and event.time - burst[0] <= timedelta(minutes=10):
                emit("D002", "high", event, burst[1] + [event], key,
                     timedelta(minutes=10), "Successful authentication after a failure burst.")
            # A success resets the consecutive-failure accumulator.
            failures.pop(key, None)
            last_burst.pop(key, None)
        elif event.kind == "privileged_group_add":
            emit("D003", "high", event, [event], key, timedelta(0),
                 "Privileged-group change recorded; verify authorization and change ticket.")
        elif event.kind == "network_transfer" and event.destination_zone == "external":
            group = (*key, event.destination)
            q = transfers[group]
            total = transfer_totals[group] + event.bytes_out
            q.append(event)
            while q and event.time - q[0].time > timedelta(minutes=10):
                total -= q.popleft().bytes_out
            transfer_totals[group] = total
            if total >= 100 * MIB:
                emit("D004", "medium", event, list(q), group, timedelta(minutes=10),
                     f"{total / MIB:.2f} MiB in 10 minutes to one external destination.")
    return alerts


def write_database(path, events, alerts):
    # Exclusive creation avoids overwriting existing evidence.
    with Path(path).open("xb"):
        pass
    con = sqlite3.connect(path)
    try:
        with con:
            con.executescript("""
            CREATE TABLE events (
                id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, kind TEXT NOT NULL,
                actor TEXT NOT NULL, host TEXT NOT NULL, source_ip TEXT NOT NULL,
                destination TEXT NOT NULL, destination_zone TEXT NOT NULL, bytes_out INTEGER NOT NULL
            );
            CREATE TABLE alerts (
                alert_id TEXT PRIMARY KEY, rule TEXT NOT NULL, severity TEXT NOT NULL,
                timestamp TEXT NOT NULL, actor TEXT NOT NULL, host TEXT NOT NULL,
                source_ip TEXT NOT NULL, detail TEXT NOT NULL
            );
            CREATE TABLE alert_evidence (alert_id TEXT REFERENCES alerts(alert_id),
                event_id TEXT REFERENCES events(id), PRIMARY KEY(alert_id,event_id));
            CREATE INDEX events_actor_time ON events(actor,timestamp);
            """)
            con.execute("PRAGMA foreign_keys = ON")
            con.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                            [tuple(asdict(e).values()) for e in events])
            con.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?)", [
                tuple(a[k] for k in ("alert_id","rule","severity","timestamp","actor","host","source_ip","detail"))
                for a in alerts])
            con.executemany("INSERT INTO alert_evidence VALUES (?,?)",
                            [(a["alert_id"], e) for a in alerts for e in a["evidence_ids"]])
    finally:
        con.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--database", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.output.exists() or (args.database and args.database.exists()):
            raise ValueError("output already exists")
        if args.database and args.output.resolve() == args.database.resolve():
            raise ValueError("output and database must be separate files")
        events = load_events(args.input)
        alerts = detect(events)
        report = {"event_count": len(events), "alert_count": len(alerts), "alerts": alerts}
        if args.database:
            write_database(args.database, events, alerts)
        with args.output.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2, ensure_ascii=False)
            file.write("\n")
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(2, f"Error: {exc}\n")
    print(f"{len(events)} events, {len(alerts)} alerts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
