# pinkred | Redha Ferdi — ARTEX Defense Lab
"""Offline behavior correlation on fictional, preclassified defender telemetry."""
import argparse
from collections import defaultdict, Counter
from datetime import datetime, timezone, timedelta
from html import escape
import json
from pathlib import Path
import re
import sys
import urllib.request
import urllib.error
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
FIELDS = {"synthetic", "case_id", "event_id", "time", "entity", "source", "kind"}
KINDS = {"web_anomaly", "identity_anomaly", "privileged_change", "sensitive_read",
         "egress_alert", "endpoint_alert", "normal_activity"}
SOURCES = {"waf", "iam", "edr", "dlp", "network", "application"}
ID = re.compile(r"[A-Za-z0-9_-]{1,60}\Z")
MAX_EVENTS = 10000
MAX_FILE = 2_000_000

def read_json(path):
    if path.stat().st_size > MAX_FILE:
        raise ValueError("File too large")
    return json.loads(path.read_text(encoding="utf-8-sig"))

def parse_events(raw):
    if not isinstance(raw, list) or len(raw)>MAX_EVENTS:
        raise ValueError("Expected bounded event array")
    result=[]; ids=set()
    for evt in raw:
        if not isinstance(evt, dict) or set(evt)!=FIELDS or evt["synthetic"] is not True:
            raise ValueError("Only pinkred fictional event schema is accepted")
        for field in ("case_id","event_id","entity"):
            if not isinstance(evt[field],str) or not ID.fullmatch(evt[field]):
                raise ValueError("Invalid fictional identifier")
        if evt["event_id"] in ids:
            raise ValueError("Duplicate event ID")
        ids.add(evt["event_id"])
        if evt["kind"] not in KINDS or evt["source"] not in SOURCES:
            raise ValueError("Invalid event kind/source")
        stamp=datetime.fromisoformat(evt["time"].replace("Z","+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("Timezone required")
        result.append(dict(evt,time=stamp.astimezone(timezone.utc)))
    return sorted(result,key=lambda e:(e["time"],e["event_id"]))

def rules():
    return read_json(ROOT/"rules/catalog.json")

def match_window(events, rule):
    # Demonstration thresholds only; not signatures of ARTEX itself.
    required=rule["required"]
    counts=Counter(e["kind"] for e in events)
    return all(counts[k]>=n for k,n in required.items()) and len({e["source"] for e in events if e["kind"] in required})>=rule["min_sources"]

def analyze(events):
    grouped=defaultdict(list)
    for e in events:grouped[e["case_id"],e["entity"]].append(e)
    alerts=[]
    for (case,entity),items in sorted(grouped.items()):
        for rule in rules():
            left=0
            for right,last in enumerate(items):
                while last["time"]-items[left]["time"]>timedelta(seconds=rule["window_seconds"]):
                    left+=1
                window=items[left:right+1]
                if match_window(window,rule):
                    relevant=[e for e in window if e["kind"] in rule["required"]]
                    alerts.append({"case_id":case,"entity":entity,"rule":rule["id"],
                                   "title":rule["title"],"severity":rule["severity"],
                                   "playbook":rule["playbook"],"evidence_ids":[e["event_id"] for e in relevant],
                                   "observed_at":last["time"].isoformat(),"status":"review_required"})
                    break
    return alerts

def evaluate(events, expected):
    alerts=analyze(events)
    actual=defaultdict(set)
    for e in events:actual[e["case_id"]]
    for a in alerts:actual[a["case_id"]].add(a["rule"])
    if set(expected)!=set(actual):
        raise ValueError("Fixture case IDs and expectation IDs differ")
    scenarios=[]
    for case in sorted(expected):
        value=expected[case]
        wanted=sorted(value["rules"])
        got=sorted(actual[case])
        scenarios.append({"id":case,"description":value["description"],"expected":wanted,
                          "observed":got,"passed":wanted==got})
    return {"author":"Redha Ferdi","brand":"pinkred","schema":"pinkred.artex-defense.v1",
            "scope":"Synthetic preclassified defender signals; no ARTEX binary or attribution",
            "actions_executed":False,"event_count":len(events),"alert_count":len(alerts),
            "cases":scenarios,"alerts":alerts,"passed":sum(x["passed"] for x in scenarios),
            "total":len(scenarios)}

def prompt_for(report):
    return ("Tu es un assistant d'analyse SOC. Ce rapport contient exclusivement des signaux fictifs "
            "et préclassés. Résume les alertes et preuves, distingue observation et hypothèse, "
            "liste les vérifications défensives et propose les playbooks déjà indiqués. "
            "Ne fais aucune attribution à ARTEX, ne propose aucune action offensive ni commande. "
            "Aucune action réelle; les décisions appartiennent à un analyste humain.\n\n"
            +json.dumps(report,ensure_ascii=False,indent=2))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def ollama_review(report,model,opener=None):
    if not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,100}",model) or model.lower().endswith("-cloud"):
        raise ValueError("Specify a locally installed Ollama model, not cloud models")
    # Explicit optional local-only endpoint. Server's own configuration is user's responsibility.
    request=urllib.request.Request("http://127.0.0.1:11434/api/generate",
        data=json.dumps({"model":model,"prompt":prompt_for(report),"stream":False,
                         "options":{"temperature":0.1,"num_predict":700}}).encode(),
        headers={"Content-Type":"application/json"})
    opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(request,timeout=120) as resp:
        data=resp.read(1_000_001)
    if len(data)>1_000_000:raise ValueError("Ollama response too large")
    output=json.loads(data)
    if output.get("done") is not True or not isinstance(output.get("response"),str):
        raise ValueError("Incomplete Ollama response")
    return output["response"]

def dashboard(report):
    def e(v):return escape(str(v))
    rows=[]
    for case in report["cases"]:
        status="PASS" if case["passed"] else "FAIL"
        rows.append(f'<tr><td>{e(case["id"])}</td><td>{e(case["description"])}</td><td>{e(", ".join(case["expected"]) or "Aucune")}</td><td>{e(", ".join(case["observed"]) or "Aucune")}</td><td class="{status}">{status}</td></tr>')
    alerts=[]
    for a in report["alerts"]:
        alerts.append(f'<tr><td>{e(a["case_id"])}</td><td>{e(a["rule"])}</td><td>{e(a["title"])}</td><td>{e(a["severity"])}</td><td>{e(a["playbook"])}</td><td>{e(", ".join(a["evidence_ids"]))}</td></tr>')
    return f"""<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>pinkred ARTEX Defense Lab</title><style>
*{{box-sizing:border-box}} body{{margin:0;background:#101a27;color:#e8f0f8;font:15px system-ui,Arial,sans-serif}}main{{max-width:1380px;margin:auto;padding:32px}}header{{padding:8px 0 24px;border-bottom:1px solid #33475b}}h1{{font-size:clamp(26px,4vw,40px);margin:10px 0}}.brand{{color:#82d8ea;font-weight:700;letter-spacing:1.6px}}p{{color:#acc0d2;line-height:1.55}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:26px 0}}.card{{padding:20px;background:#1a293a;border:1px solid #34495e;border-radius:12px}}.card b{{display:block;font-size:33px;margin-top:8px}}.PASS{{color:#7ee0aa;font-weight:700}}.FAIL{{color:#ff9797;font-weight:700}}.scroll{{overflow:auto;border:1px solid #34495e;border-radius:10px}}table{{border-collapse:collapse;width:100%;min-width:800px}}th,td{{padding:13px;border-bottom:1px solid #304253;text-align:left}}th{{background:#1b2b3c;color:#8ed8eb}}footer{{color:#a7bacb;margin-top:30px}}
</style></head><body><main><header><div class="brand">pinkred / THREAT DEFENSE</div><h1>ARTEX Defense Lab</h1><p>Redha Ferdi · Sécurité opérationnelle et gouvernance RSSI. Corrélation de signaux synthétiques ; aucune attribution à un outil réel.</p></header>
<div class="cards"><div class="card">Événements<b>{report["event_count"]}</b></div><div class="card">Scénarios validés<b class="PASS">{report["passed"]}/{report["total"]}</b></div><div class="card">Alertes de simulation<b>{report["alert_count"]}</b></div><div class="card">Actions système<b>0</b></div></div>
<h2>Validation des scénarios</h2><div class="scroll"><table><thead><tr><th>Cas</th><th>Scénario</th><th>Attendu</th><th>Observé</th><th>Test</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<h2>Alertes et playbooks</h2><div class="scroll"><table><thead><tr><th>Cas</th><th>Règle</th><th>Signal</th><th>Gravité indicative</th><th>Playbook</th><th>IDs de preuve</th></tr></thead><tbody>{''.join(alerts)}</tbody></table></div>
<footer>Alertes à examiner, non incidents confirmés. Contrôles de laboratoire uniquement ; aucun SIEM éditeur exécuté. Aucun logiciel ARTEX fourni.</footer></main></body></html>"""

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,help="New output directory; default timestamped run")
    p.add_argument("--open",action="store_true",help="Open generated local dashboard")
    p.add_argument("--ollama-model",help="Optional local Ollama model, advisory text only")
    a=p.parse_args(argv)
    try:
        # CLI deliberately reads only packaged fictional fixtures.
        report=evaluate(parse_events(read_json(ROOT/"data/events.json")),read_json(ROOT/"data/expectations.json"))
        out=a.output or ROOT/"runs"/datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        out.mkdir(parents=True,exist_ok=False)
        (out/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        (out/"dashboard.html").write_text(dashboard(report),encoding="utf-8")
        (out/"soc-review-prompt.txt").write_text(prompt_for(report),encoding="utf-8")
        if a.ollama_model:
            try:
                review=ollama_review(report,a.ollama_model)
                (out/"ai-review.txt").write_text("UNVERIFIED AI SUGGESTIONS — HUMAN REVIEW REQUIRED\n\n"+review,encoding="utf-8")
            except (OSError,ValueError,TypeError) as exc:
                print(f"Optional Ollama review unavailable: {exc}",file=sys.stderr)
                return 2
        print(f"pinkred ARTEX Defense Lab: {report['passed']}/{report['total']} scenarios; {report['alert_count']} alerts")
        print(f"Report: {out}")
        if a.open:webbrowser.open((out/"dashboard.html").resolve().as_uri())
        return 0 if report["passed"]==report["total"] else 1
    except (OSError,ValueError,TypeError,KeyError) as exc:p.exit(2,f"Error: {exc}\n")

if __name__=="__main__":
    raise SystemExit(main())
