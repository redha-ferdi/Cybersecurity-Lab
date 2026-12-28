# Author: Redha Ferdi | Brand: pinkred | 2026
"""Offline Purple Team validation of pinkred local fixtures and reference rules."""
import argparse
from datetime import datetime, timedelta, timezone
from html import escape
import json
from pathlib import Path
import subprocess
import sys
import tempfile

try:
    from .soc_lab import parse_event, detect, MIB
except ImportError:
    from soc_lab import parse_event, detect, MIB

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "02-pinkred-Purple-Team/catalog.json"
SCHEMA = "pinkred.pentest.telemetry.v1"
WEB_FIELDS = {
    "PT-01": "foreign_demo_record_returned",
    "PT-02": "demo_metadata_exposed",
    "PT-03": "raw_marker",
    "PT-04": "internal_component_exposed",
    "PT-05": "missing_or_incorrect_headers",
}
BASE_TIME = datetime(2026, 1, 15, 9, tzinfo=timezone.utc)

def run_json(args, cwd):
    result = subprocess.run([sys.executable, *args], cwd=cwd, check=True,
                            capture_output=True, encoding="utf-8", timeout=90)
    return json.loads(result.stdout)

def catalog():
    return json.loads(CATALOG.read_text(encoding="utf-8"))

def validate_telemetry(data):
    if data.get("schema") != SCHEMA or data.get("fixture_only") is not True:
        raise ValueError("Expected fixture telemetry v1")
    rows = data.get("events")
    if not isinstance(rows, list) or len(rows) != 10:
        raise ValueError("Expected ten observations")
    indexed = {}
    for row in rows:
        key = (row["test_id"], row["phase"])
        test, phase = key
        if test not in WEB_FIELDS or phase not in ("before", "after") or key in indexed:
            raise ValueError("Unexpected or duplicate observation")
        fields = {WEB_FIELDS[test]} | ({"encoded_marker"} if test == "PT-03" else set())
        obs = row["observations"]
        if set(row) != {"test_id", "phase", "status", "observations"} or set(obs) != fields:
            raise ValueError("Invalid observation fields")
        if type(row["status"]) is not int or not 100 <= row["status"] <= 599:
            raise ValueError("Invalid HTTP status")
        for field, value in obs.items():
            if field == "missing_or_incorrect_headers":
                allowed = {"x-content-type-options", "content-security-policy", "referrer-policy"}
                if not isinstance(value, list) or any(x not in allowed for x in value) or len(set(value)) != len(value):
                    raise ValueError("Invalid header list")
            elif type(value) is not bool:
                raise ValueError("Expected boolean observation")
        indexed[key] = row
    return indexed

def web_findings(row):
    # Evidence check, not an HTTP IDS rule.
    test = row["test_id"]
    obs = row["observations"]
    status = row["status"]
    trigger = bool(obs[WEB_FIELDS[test]])
    expected_positive = {"PT-01": 200, "PT-02": 200, "PT-03": 200, "PT-04": 500, "PT-05": 200}
    if trigger and status != expected_positive[test]:
        raise ValueError("Inconsistent positive observation")
    expected_negative = {"PT-01": 404, "PT-02": 404, "PT-03": 200, "PT-04": 400, "PT-05": 200}
    if not trigger and status != expected_negative[test]:
        raise ValueError("Inconsistent negative observation")
    if test == "PT-03" and obs["encoded_marker"] == trigger:
        raise ValueError("Inconsistent marker observation")
    return [f"WEB-{test[-2:]}"] if trigger else []

def soc_fixture(pid, positive):
    """Reuse SOC D001-D004 for relevant scenarios. Inputs are synthetic."""
    def event(i, kind, **kwargs):
        return parse_event(dict(id=f"{pid}-D-{i}", timestamp=(BASE_TIME+timedelta(seconds=i*30)).isoformat(),
                                kind=kind, actor="demo-user", host="demo-host", source_ip="192.0.2.10", **kwargs))
    if pid in ("PUR-006", "PUR-007"):
        events = [event(i, "auth_failure") for i in range(5 if positive else 4)]
        if pid == "PUR-007":
            events += [event(5, "auth_success")]
        return events
    if pid == "PUR-008":
        return [event(0, "privileged_group_add")] if positive else [event(0, "auth_success")]
    if pid == "PUR-011":
        return [event(0, "network_transfer", destination="198.51.100.10",
                      destination_zone="external", bytes_out=(120 if positive else 20)*MIB)]
    return []

def pr_fixture(pid, positive):
    kinds = {"PUR-006":"auth_failure", "PUR-007":"auth_success", "PUR-008":"privilege_change",
             "PUR-009":"powershell_alert", "PUR-010":"malware_alert", "PUR-012":"log_clear"}
    if pid not in kinds:
        return []
    n = (5 if positive else 4) if pid == "PUR-006" else 1
    events = []
    for i in range(n):
        ts = BASE_TIME + timedelta(seconds=i*30)
        events.append(dict(lab="pinkred", event_id=f"{pid}-PR-{i}",
            timestamp=ts.isoformat(), lab_bucket=str(int(ts.timestamp())//300*300),
            source="synthetic", host="demo-host", user="demo-user", source_ip="192.0.2.10",
            event_type=kinds[pid], signal="review" if positive else "normal",
            message="Fictional Purple Team fixture"))
    return events

def reference_validate(cybersecurity, pid, positive):
    events = pr_fixture(pid, positive)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/"events.json"
        path.write_text(json.dumps(events), encoding="utf-8")
        report = run_json(["12-pinkred-SIEM-Simulator/src/pinkred_siem.py", str(path)], cybersecurity)
    if report["actions_executed"] is not False:
        raise ValueError("Expected read-only reference simulator")
    return report["alerts"], events

def evaluate(telemetry, cyber, reference=reference_validate):
    indexed = validate_telemetry(telemetry)
    records = []
    for case in catalog():
        pid = case["id"]
        expected = [case[k] for k in ("web_rule", "soc_rule", "reference_rule") if case[k]]
        if pid == "PUR-007":
            expected.insert(0, "D001")
        evidence = {}
        for phase in ("positive", "negative"):
            positive = phase == "positive"
            found = []
            details = {}
            if case["pentest"]:
                row = indexed[case["pentest"], "before" if positive else "after"]
                found.extend(web_findings(row))
                details["web_observation"] = row
            if case["soc_rule"]:
                events = soc_fixture(pid, positive)
                alerts = detect(events)
                found.extend(a["rule"] for a in alerts)
                details["soc_alerts"] = alerts
                details["soc_events"] = [e.__dict__ for e in events]
            if case["reference_rule"]:
                alerts, events = reference(cyber, pid, positive)
                found.extend(a["rule_id"] for a in alerts)
                details["reference_alerts"] = alerts
                details["reference_events"] = events
            evidence[phase] = dict(rule_ids=sorted(set(found)), **details)
        # D001 is also expected for the positive D002 sequence.
        allowed_positive = set(expected)
        detected = set(evidence["positive"]["rule_ids"])
        positive_ok = set(expected).issubset(detected) and detected.issubset(allowed_positive)
        negative_ok = not evidence["negative"]["rule_ids"]
        records.append(dict(id=pid, title=case["title"], playbook=case["playbook"], expected=expected,
                            mode="loopback_pre_post" if case["pentest"] else "synthetic_positive_negative",
                            positive_ok=positive_ok, negative_ok=negative_ok, passed=positive_ok and negative_ok,
                            action=case["action"], evidence=evidence))
    return dict(brand="pinkred", author="Redha Ferdi", schema="pinkred.purple.report.v1",
                scope="Local fixtures only; no native commercial SIEM validation",
                actions_executed=False, scenarios=records, count=len(records),
                passed=sum(r["passed"] for r in records),
                positive_passed=sum(r["positive_ok"] for r in records),
                negative_passed=sum(r["negative_ok"] for r in records))

def dashboard(report):
    rows = []
    for r in report["scenarios"]:
        state = "PASS" if r["passed"] else "FAIL"
        pos = ", ".join(r["evidence"]["positive"]["rule_ids"]) or "—"
        neg = ", ".join(r["evidence"]["negative"]["rule_ids"]) or "—"
        cells = [r["id"], r["title"], r["mode"], ", ".join(r["expected"]), pos, neg, r["playbook"]]
        row = "".join(f"<td>{escape(v)}</td>" for v in cells)
        rows.append(f'<tr data-state="{state}" data-mode="{escape(r["mode"])}">{row}<td><span class="{state}">{state}</span></td></tr>')
    n = report["count"]
    pct = 100*report["passed"]/n if n else 0
    return f"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>pinkred Purple Team</title><style>
*{{box-sizing:border-box}} body{{margin:0;background:#0d1621;color:#e3edf6;font:15px system-ui,sans-serif}} main{{max-width:1450px;margin:auto;padding:32px}} header{{border-bottom:1px solid #293d51;padding-bottom:24px}} h1{{font-size:clamp(25px,4vw,40px);margin:8px 0}} .brand{{color:#8ed8eb;letter-spacing:2px;font-weight:700}} p{{color:#a7bacb;line-height:1.55}} .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:26px 0}} .card{{background:#172536;border:1px solid #34495c;border-radius:12px;padding:20px}} .card b{{display:block;font-size:34px;margin-top:8px}} .green,.PASS{{color:#7ee0aa}} .FAIL{{color:#ff9797}} .muted{{color:#acbdce}} .table{{overflow:auto;border:1px solid #34495c;border-radius:12px}} table{{border-collapse:collapse;width:100%;min-width:920px}} th,td{{padding:13px;text-align:left;border-bottom:1px solid #2a3c4d}} th{{color:#8ed8eb;background:#172536}} tr:last-child td{{border-bottom:0}} label{{display:inline-block;margin:12px 12px 12px 0}} select,input{{color:#e3edf6;background:#172536;border:1px solid #516a80;border-radius:6px;padding:9px}} .track{{background:#283c50;height:12px;border-radius:20px;overflow:hidden}} .fill{{background:#7ee0aa;height:100%;width:{pct:.1f}%}} footer{{margin-top:24px;color:#a7bacb}}
</style></head><body><main><header><div class="brand">pinkred / SECURITY OPERATIONS</div><h1>Purple Team — validation locale</h1><p>Redha Ferdi · Preuves Web/API, corrélation SOC et règles PR · Aucun SIEM commercial exécuté.</p></header>
<section class="cards"><div class="card">Scénarios<b>{n}</b></div><div class="card">Scénarios validés<b class="green">{report["passed"]}/{n}</b></div><div class="card">Contrôles positifs<b>{report["positive_passed"]}/{n}</b></div><div class="card">Contrôles négatifs<b>{report["negative_passed"]}/{n}</b></div></section>
<p>Validation des fixtures locales : {pct:.1f}% (pas une couverture MITRE ou produit).</p><div class="track"><div class="fill"></div></div>
<h2>Résultats et playbooks</h2><label>État <select id="state"><option value="">Tous</option><option>PASS</option><option>FAIL</option></select></label><label>Mode <select id="mode"><option value="">Tous</option><option value="loopback_pre_post">Web avant/après</option><option value="synthetic_positive_negative">Synthétique</option></select></label><label>Recherche <input id="query" type="search" placeholder="PUR, règle, titre…"></label><p id="count" aria-live="polite">{n} résultat(s)</p>
<div class="table"><table><thead><tr><th>ID</th><th>Scénario</th><th>Mode</th><th>Attendu</th><th>Positif</th><th>Négatif</th><th>Playbook</th><th>État</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<footer>Contrôles WEB = preuves de test. Contrôles négatifs synthétiques ≠ remédiation réelle. Rapport JSON : voir le dossier de sortie. Aucune action automatique.</footer></main>
<script>const state=document.getElementById('state'),mode=document.getElementById('mode'),query=document.getElementById('query');function filter(){{let n=0;document.querySelectorAll('tbody tr').forEach(r=>{{const ok=(!state.value||state.value===r.dataset.state)&&(!mode.value||mode.value===r.dataset.mode)&&r.textContent.toLowerCase().includes(query.value.toLowerCase());r.hidden=!ok;if(ok)n++;}});document.getElementById('count').textContent=n+' résultat(s)';}}[state,mode,query].forEach(e=>e.addEventListener('input',filter));</script></body></html>"""

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pentest", type=Path, default=ROOT.parent/"Pentest-Lab")
    parser.add_argument("--cybersecurity", type=Path, default=ROOT.parent/"Cybersecurity")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.output.exists():
            raise ValueError("Output directory already exists")
        cyber, pentest = args.cybersecurity.resolve(), args.pentest.resolve()
        if not (pentest/"pentest/telemetry.py").is_file() or not (cyber/"12-pinkred-SIEM-Simulator/src/pinkred_siem.py").is_file():
            raise ValueError("Apply all three updates first; check repository paths")
        telemetry = run_json(["-m", "pentest.telemetry"], pentest)
        report = evaluate(telemetry, cyber)
        args.output.mkdir()
        (args.output/"report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
        (args.output/"dashboard.html").write_text(dashboard(report), encoding="utf-8")
        print(f"pinkred: {report['passed']}/{report['count']} validated; {args.output}")
        return 0 if report["passed"] == report["count"] else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"Error: {exc}\n")

if __name__ == "__main__":
    raise SystemExit(main())
