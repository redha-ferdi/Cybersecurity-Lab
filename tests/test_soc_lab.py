import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from src.soc_lab import detect, load_events, parse_event, write_database, main, MIB

ROOT=Path(__file__).resolve().parents[1]
def event(i, minute, kind="auth_failure", **kw):
    d=dict(id=f"E{i}",timestamp=f"2026-01-15T09:{minute:02d}:00Z",
           kind=kind,actor="demo",host="lab",source_ip="192.0.2.1")
    d.update(kw)
    return parse_event(d)


class TestLab(unittest.TestCase):
    def test_reference(self):
        events=load_events(ROOT/"data/events.jsonl")
        self.assertEqual(len(events),14)
        self.assertEqual([a["rule"] for a in detect(events)],["D001","D002","D003","D004"])

    def test_empty(self):
        self.assertEqual(detect([]),[])

    def test_timezone(self):
        e=event(1,0,timestamp="2026-01-15T10:00:00+01:00")
        self.assertEqual(e.timestamp,"2026-01-15T09:00:00.000000Z")

    def test_naive_timestamp(self):
        with self.assertRaises(ValueError):
            event(1,0,timestamp="2026-01-15T09:00:00")

    def test_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"input.jsonl"
            x=event(1,0).__dict__
            p.write_text(json.dumps(x)+"\n"+json.dumps(x))
            with self.assertRaisesRegex(ValueError,"duplicate"):
                load_events(p)

    def test_window_boundary(self):
        events=[event(i,m) for i,m in enumerate([0,1,2,3,5])]
        self.assertEqual([a["rule"] for a in detect(events)],["D001"])

    def test_window_expired(self):
        events=[event(i,m) for i,m in enumerate([0,1,2,3,6])]
        self.assertEqual(detect(events),[])

    def test_separate_actor(self):
        events=[event(i,i,actor="other" if i==4 else "demo") for i in range(5)]
        self.assertEqual(detect(events),[])

    def test_success_resets(self):
        events=[event(i,i) for i in range(4)]+[event(5,4,"auth_success"),event(6,5)]
        self.assertEqual(detect(events),[])

    def test_late_success(self):
        events=[event(i,i) for i in range(5)]+[event(9,15,"auth_success")]
        self.assertEqual([a["rule"] for a in detect(events)],["D001"])

    def test_unsorted(self):
        events=[event(i,i) for i in range(5)]
        self.assertEqual(detect(events),detect(list(reversed(events))))

    def test_transfer_threshold(self):
        e=[event(i,i,"network_transfer",destination="198.51.100.1",
                 destination_zone="external",bytes_out=n*MIB) for i,n in enumerate([40,60])]
        self.assertEqual(detect(e)[0]["rule"],"D004")

    def test_internal_transfer(self):
        e=event(1,0,"network_transfer",destination="lab",destination_zone="internal",bytes_out=250*MIB)
        self.assertEqual(detect([e]),[])

    def test_transfer_destinations_separate(self):
        e=[event(i,i,"network_transfer",destination=f"198.51.100.{i+1}",
                 destination_zone="external",bytes_out=60*MIB) for i in range(2)]
        self.assertEqual(detect(e),[])

    def test_cooldown(self):
        events=[event(i,i//2) for i in range(10)]
        self.assertEqual([a["rule"] for a in detect(events)],["D001"])

    def test_database_evidence(self):
        events=load_events(ROOT/"data/events.jsonl")
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"data.db"
            write_database(p,events,detect(events))
            with sqlite3.connect(p) as con:
                self.assertEqual(con.execute("select count(*) from alerts").fetchone()[0],4)
                self.assertEqual(con.execute("select count(*) from alert_evidence").fetchone()[0],14)
                self.assertEqual(con.execute("PRAGMA foreign_key_check").fetchall(),[])
            with self.assertRaises(FileExistsError):
                write_database(p,events,[])

    def test_cli_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"report.json"
            args=[str(ROOT/"data/events.jsonl"),"--output",str(p)]
            self.assertEqual(main(args),0)
            original=p.read_bytes()
            with self.assertRaises(SystemExit) as exc:
                main(args)
            self.assertEqual(exc.exception.code,2)
            self.assertEqual(p.read_bytes(),original)


if __name__=="__main__":
    unittest.main()
