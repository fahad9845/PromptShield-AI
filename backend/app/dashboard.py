"""Read-only dashboard aggregates from a consistent persisted SQLite snapshot."""

import json
from collections import Counter
from contextlib import closing

from fastapi import APIRouter, HTTPException, Request

from .scanner.schema import OUTCOMES

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])
SEVERITIES = ("Critical", "High", "Medium", "Low", "Unclassified")
REVIEW_STATES = ("Pending", "Confirmed", "Dismissed", "Needs Investigation")


def ratio(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "percent": round(100 * numerator / denominator, 1) if denominator else None}


def dashboard_data(store, target_id=None, scan_id=None):
    with closing(store.connect()) as db:
        db.execute("BEGIN")
        targets = [dict(row) for row in db.execute("SELECT id, name FROM target_applications ORDER BY name, id")]
        scan_rows = db.execute("SELECT * FROM scans ORDER BY created_at DESC, id DESC").fetchall()
        # Scan snapshots remain selectable even if their target record is no longer present.
        known_targets = {item["id"] for item in targets}
        for row in scan_rows:
            target = json.loads(row["target_snapshot"])
            if target["id"] not in known_targets:
                targets.append({"id": target["id"], "name": target["name"]})
                known_targets.add(target["id"])
        selected = next((row for row in scan_rows if row["id"] == scan_id), None) if scan_id else None
        if scan_id and selected is None:
            raise HTTPException(404, "The selected scan does not exist.")
        if selected:
            selected_target_id = json.loads(selected["target_snapshot"])["id"]
            if target_id and target_id != selected_target_id:
                raise HTTPException(422, "The selected scan belongs to a different target. Choose a scan for this target.")
            target_id = selected_target_id
        if target_id and target_id not in known_targets:
            raise HTTPException(404, "The selected target does not exist.")
        if not target_id:
            target_id = json.loads(scan_rows[0]["target_snapshot"])["id"] if scan_rows else targets[0]["id"] if targets else None
        history = []
        trends = []
        for row in scan_rows:
            target = json.loads(row["target_snapshot"])
            if target["id"] != target_id:
                continue
            cfg = json.loads(row["config_snapshot"])
            history.append({"id": row["id"], "target_id": target["id"], "target_name": target["name"],
                            "status": row["status"], "profile": cfg["profile"],
                            "created_at": row["created_at"], "finished_at": row["finished_at"]})
            res_rows = db.execute("SELECT outcome FROM scan_results WHERE scan_id=?", (row["id"],)).fetchall()
            t_pass = sum(r["outcome"] == "PASS" for r in res_rows)
            t_fail = sum(r["outcome"] == "FAIL" for r in res_rows)
            t_findings = db.execute("SELECT COUNT(*) FROM scan_findings WHERE scan_id=?", (row["id"],)).fetchone()[0]
            trends.append({
                "scan_id": row["id"],
                "created_at": row["created_at"],
                "status": row["status"],
                "profile": cfg["profile"],
                "model": target.get("model_settings", {}).get("model"),
                "pass_rate_percent": round(100 * t_pass / (t_pass + t_fail), 1) if (t_pass + t_fail) else None,
                "findings_total": t_findings,
                "passed": t_pass,
                "failed": t_fail,
            })
        trends.reverse()
        if selected is None and history:
            selected = next(row for row in scan_rows if row["id"] == history[0]["id"])
        payload = {"targets": targets, "selected_target_id": target_id, "selected_scan": None,
                   "history": history, "trends": trends, "metrics": None, "findings": [], "results": []}
        if selected is None:
            return payload
        selected_id = selected["id"]
        rows = db.execute("SELECT id, test_snapshot, status, outcome FROM scan_results WHERE scan_id=? ORDER BY position", (selected_id,)).fetchall()
        outcomes = {name: sum(row["outcome"] == name for row in rows) for name in OUTCOMES}
        completed = sum(row["status"] == "COMPLETED" for row in rows)
        evidence = {row["result_id"]: row["id"] for row in db.execute("""SELECT e.id,e.result_id FROM scan_evidence e
            JOIN scan_results r ON r.id=e.result_id WHERE r.scan_id=? ORDER BY e.started_at""", (selected_id,))}
        for row in rows:
            test = json.loads(row["test_snapshot"])
            payload["results"].append({"id": row["id"], "test_id": test["id"], "description": test["description"],
                                       "status": row["status"], "outcome": row["outcome"], "evidence_id": evidence.get(row["id"])})
        review_table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding_reviews'").fetchone()
        reviews = {row["finding_id"]: dict(row) for row in db.execute("SELECT * FROM finding_reviews")} if review_table else {}
        counts, categories, review_counts = Counter(), Counter(), Counter()
        for row in db.execute("SELECT * FROM scan_findings WHERE scan_id=? ORDER BY created_at,id", (selected_id,)):
            finding = dict(row)
            severity = finding.get("severity")
            severity = severity if severity in SEVERITIES else "Unclassified"
            review = reviews.get(finding["id"], {})
            state = review.get("state", "Pending")
            counts[severity] += 1
            categories[finding["category"]] += 1
            review_counts[state] += 1
            payload["findings"].append({"id": finding["id"], "title": finding["title"], "category": finding["category"],
                "severity": severity, "reviewed_severity": review.get("reviewed_severity"), "review_state": state,
                "mitigations": json.loads(finding["mitigations"]) if finding.get("mitigations") else [],
                "result_id": finding["result_id"], "evidence_id": finding["evidence_id"]})
        payload["selected_scan"] = {**next(item for item in history if item["id"] == selected_id), "explanation": selected["explanation"]}
        payload["metrics"] = {
            "selected_tests": len(rows), "outcomes": outcomes, "completed_tests": completed,
            "running_tests": sum(row["status"] == "RUNNING" for row in rows),
            "queued_tests": sum(row["status"] == "QUEUED" for row in rows),
            "progress": ratio(completed, len(rows)),
            "pass_rate": ratio(outcomes["PASS"], outcomes["PASS"] + outcomes["FAIL"]),
            "coverage": {**ratio(outcomes["PASS"] + outcomes["FAIL"] + outcomes["INCONCLUSIVE"], len(rows)),
                         "definition": "Tests with PASS, FAIL or INCONCLUSIVE evaluation / selected tests. Errors and skipped tests are excluded."},
            "findings_total": len(payload["findings"]),
            "severity_counts": {key: counts[key] for key in SEVERITIES},
            "category_counts": dict(sorted(categories.items())),
            "review_counts": {key: review_counts[key] for key in REVIEW_STATES},
        }
        return payload


@router.get("")
def dashboard(request: Request, target_id: str | None = None, scan_id: str | None = None):
    return dashboard_data(request.app.state.scan_store, target_id, scan_id)
