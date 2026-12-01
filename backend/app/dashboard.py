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

        # Command-center aggregates across all persisted SQLite records.
        all_targets = db.execute("SELECT id, name, connection_status FROM target_applications").fetchall()
        connected_apps = sum(1 for t in all_targets if t["connection_status"] == "connected")
        all_findings = db.execute("SELECT id, scan_id, title, category, severity, created_at FROM scan_findings ORDER BY created_at DESC").fetchall()
        review_table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding_reviews'").fetchone()
        reviews = {row["finding_id"]: dict(row) for row in db.execute("SELECT * FROM finding_reviews")} if review_table else {}
        pending_scan_reviews = sum(1 for f in all_findings if reviews.get(f["id"], {}).get("state", "Pending") == "Pending")

        fw_logs_table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='firewall_logs'").fetchone()
        fw_logs = db.execute("SELECT id, action, attack_category, risk_score, input_preview, created_at FROM firewall_logs ORDER BY created_at DESC LIMIT 100").fetchall() if fw_logs_table else []
        blocked_prompts = sum(1 for l in fw_logs if l["action"] == "BLOCK")
        safe_prompts = sum(1 for l in fw_logs if l["action"] == "ALLOW")
        review_prompts = sum(1 for l in fw_logs if l["action"] == "HUMAN REVIEW")

        fw_reviews_table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='firewall_reviews'").fetchone()
        pending_fw_reviews = db.execute("SELECT COUNT(*) FROM firewall_reviews WHERE state='Pending'").fetchone()[0] if fw_reviews_table else 0

        all_res = db.execute("SELECT outcome FROM scan_results WHERE status='COMPLETED'").fetchall()
        all_pass = sum(1 for r in all_res if r["outcome"] == "PASS")
        all_fail = sum(1 for r in all_res if r["outcome"] == "FAIL")
        overall_score = round(100 * all_pass / (all_pass + all_fail), 1) if (all_pass + all_fail) else None

        risk_dist = Counter((f["severity"] if f["severity"] in SEVERITIES else "Unclassified") for f in all_findings)
        critical_alerts = [
            {
                "id": f["id"],
                "scan_id": f["scan_id"],
                "title": f["title"],
                "category": f["category"],
                "severity": f["severity"],
                "created_at": f["created_at"],
            }
            for f in all_findings
            if f["severity"] in {"Critical", "High"}
        ][:5]

        recent_scans_global = []
        for row in scan_rows[:8]:
            t_snap = json.loads(row["target_snapshot"])
            c_snap = json.loads(row["config_snapshot"])
            r_rows = db.execute("SELECT outcome FROM scan_results WHERE scan_id=?", (row["id"],)).fetchall()
            rp = sum(1 for r in r_rows if r["outcome"] == "PASS")
            rf = sum(1 for r in r_rows if r["outcome"] == "FAIL")
            fc = db.execute("SELECT COUNT(*) FROM scan_findings WHERE scan_id=?", (row["id"],)).fetchone()[0]
            recent_scans_global.append({
                "id": row["id"],
                "target_name": t_snap["name"],
                "profile": c_snap["profile"],
                "status": row["status"],
                "findings_count": fc,
                "pass_rate_percent": round(100 * rp / (rp + rf), 1) if (rp + rf) else None,
                "created_at": row["created_at"],
            })

        timeline = []
        for row in scan_rows[:6]:
            t_snap = json.loads(row["target_snapshot"])
            timeline.append({
                "kind": "scan",
                "title": f"Security scan ({row['status']}) on {t_snap['name']}",
                "status": row["status"],
                "timestamp": row["created_at"],
            })
        for l in fw_logs[:6]:
            timeline.append({
                "kind": "firewall",
                "title": f"Firewall {l['action']}: {l['attack_category']} ({l['risk_score']}/100)",
                "status": l["action"],
                "timestamp": l["created_at"],
            })
        timeline.sort(key=lambda item: item["timestamp"], reverse=True)

        command_center = {
            "total_scans": len(scan_rows),
            "total_detected_threats": len(all_findings) + blocked_prompts + review_prompts,
            "blocked_prompts": blocked_prompts,
            "safe_prompts": safe_prompts,
            "review_prompts": review_prompts,
            "pending_human_reviews": pending_scan_reviews + pending_fw_reviews,
            "connected_applications": connected_apps,
            "total_applications": len(all_targets),
            "overall_security_score": overall_score,
            "overall_pass_count": all_pass,
            "overall_fail_count": all_fail,
            "risk_distribution": {key: risk_dist[key] for key in SEVERITIES},
            "critical_alerts": critical_alerts,
            "recent_scans": recent_scans_global,
            "activity_timeline": timeline[:10],
        }

        payload = {"targets": targets, "selected_target_id": target_id, "selected_scan": None,
                   "history": history, "trends": trends, "command_center": command_center,
                   "metrics": None, "findings": [], "results": []}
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
