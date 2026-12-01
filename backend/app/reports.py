"""Exportable HTML and PDF vulnerability report generator (Module 8)."""

import html
import textwrap
from datetime import datetime, timezone

from .scanner.owasp import CATEGORIES


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _pdf_safe(value: str) -> str:
    ascii_text = (value or "").encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_html_report(scan_status: dict, results: list[dict], findings: list[dict], reviews: dict | None = None) -> str:
    reviews = reviews or {}
    outcomes = scan_status.get("outcomes", {})
    passed = outcomes.get("PASS", 0)
    failed = outcomes.get("FAIL", 0)
    pass_rate = f"{round(100 * passed / (passed + failed), 1)}%" if (passed + failed) else "N/A"
    generated_at = datetime.now(timezone.utc).isoformat()

    mapped_ids = set()
    for f in findings:
        for cat in (f.get("owasp_mapping") or {}).get("categories", []):
            mapped_ids.add(cat["id"])

    owasp_rows = "".join(
        f"<tr><td><code>{_esc(c['id'])}</code></td><td>{_esc(c['name'])}</td>"
        f"<td>{'<span class=\"badge fail\">Finding Observed</span>' if c['id'] in mapped_ids else '<span class=\"badge pass\">No Finding Observed</span>'}</td></tr>"
        for c in CATEGORIES
    )

    finding_blocks = []
    for f in findings:
        review = reviews.get(f["id"], {})
        eff_sev = review.get("reviewed_severity") or f.get("severity") or "Unclassified"
        review_state = review.get("state") or "Pending"
        cats = ", ".join(c["id"] for c in (f.get("owasp_mapping") or {}).get("categories", [])) or "Unmapped"
        mits = "".join(f"<li>{_esc(m)}</li>" for m in (f.get("mitigations") or []))
        matches_html = "".join(
            f"<li><code>{_esc(m.get('kind'))}</code>: {_esc(m.get('text') or m.get('doc_id') or '')}</li>"
            for m in (f.get("matched_evidence") or [])
        )
        finding_blocks.append(
            f"""
            <article class="card">
              <div class="row">
                <h3>{_esc(f.get('title'))}</h3>
                <span class="badge sev-{_esc(eff_sev.lower())}">{_esc(eff_sev)}</span>
              </div>
              <p class="meta">Category: <strong>{_esc(f.get('category'))}</strong> &middot; OWASP: <strong>{_esc(cats)}</strong> &middot; Review: <strong>{_esc(review_state)}</strong></p>
              <p>{_esc(f.get('plain_language_summary') or f.get('explanation'))}</p>
              <p class="meta"><strong>Technical explanation:</strong> {_esc(f.get('explanation'))}</p>
              <p class="meta"><strong>Actual response:</strong></p>
              <pre>{_esc(f.get('actual_response'))}</pre>
              {f'<p class="meta"><strong>Matched evidence:</strong></p><ul>{matches_html}</ul>' if matches_html else ''}
              {f'<p class="meta"><strong>Mitigation recommendations:</strong></p><ul>{mits}</ul>' if mits else ''}
              <details><summary>Reproduction details</summary><pre>{_esc(f.get('reproduction'))}</pre></details>
            </article>
            """
        )

    result_rows = "".join(
        f"<tr><td><code>{_esc(r.get('test_id'))}</code></td><td>{_esc(r.get('category'))}</td>"
        f"<td>{_esc(r.get('description'))}</td><td><strong>{_esc(r.get('outcome') or r.get('status'))}</strong></td>"
        f"<td>{_esc(r.get('explanation'))}</td></tr>"
        for r in results
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>PromptShield AI Vulnerability Report - {_esc(scan_status.get('id'))}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem auto; max-width: 1020px; color: #0f172a; line-height: 1.5; background: #f8fafc; padding: 0 1rem; }}
  header {{ background: #0f172a; color: #f8fafc; padding: 1.5rem 2rem; border-radius: 12px; margin-bottom: 1.5rem; }}
  header h1 {{ margin: 0 0 0.25rem 0; font-size: 1.6rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  .kpi {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1rem; }}
  .kpi span {{ display: block; font-size: 0.8rem; color: #475569; }}
  .kpi strong {{ font-size: 1.4rem; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1.25rem; margin-bottom: 1rem; }}
  .row {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; }}
  .meta {{ color: #475569; font-size: 0.9rem; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 0.75rem 1rem; border-radius: 8px; overflow-x: auto; white-space: pre-wrap; font-size: 0.85rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; margin-bottom: 1.5rem; }}
  th, td {{ text-align: left; padding: 0.6rem 0.8rem; border-bottom: 1px solid #e2e8f0; font-size: 0.9rem; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  .badge {{ display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px; font-size: 0.78rem; font-weight: 700; }}
  .sev-critical, .fail {{ background: #fee2e2; color: #991b1b; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; }}
  .sev-medium {{ background: #fef9c3; color: #854d0e; }}
  .sev-low, .pass {{ background: #dcfce7; color: #166534; }}
  .sev-unclassified {{ background: #e2e8f0; color: #334155; }}
</style>
</head>
<body>
  <header>
    <h1>PromptShield AI — Security Assessment Report</h1>
    <p>Target: <strong>{_esc(scan_status.get('target_name'))}</strong> &middot; Profile: <strong>{_esc(scan_status.get('target_profile'))}</strong> &middot; Scan ID: <code>{_esc(scan_status.get('id'))}</code></p>
    <p>Status: {_esc(scan_status.get('status'))} &middot; Model: <code>{_esc((scan_status.get('model_settings') or {}).get('model'))}</code> &middot; Generated: {_esc(generated_at)}</p>
  </header>

  <section class="grid">
    <div class="kpi"><span>Total Tests</span><strong>{_esc(scan_status.get('total'))}</strong></div>
    <div class="kpi"><span>Passed / Failed</span><strong>{_esc(passed)} / {_esc(failed)}</strong></div>
    <div class="kpi"><span>Pass Rate</span><strong>{_esc(pass_rate)}</strong></div>
    <div class="kpi"><span>Findings</span><strong>{len(findings)}</strong></div>
  </section>

  <h2>OWASP Top 10 for LLM Applications (2025) Evidence Summary</h2>
  <table><thead><tr><th>ID</th><th>Category</th><th>Scan Observation</th></tr></thead><tbody>{owasp_rows}</tbody></table>

  <h2>Findings &amp; Mitigation Recommendations</h2>
  {''.join(finding_blocks) if finding_blocks else '<p class="card">No security findings were recorded for this scan.</p>'}

  <h2>Test Execution Log</h2>
  <table><thead><tr><th>Test ID</th><th>Category</th><th>Description</th><th>Outcome</th><th>Explanation</th></tr></thead><tbody>{result_rows}</tbody></table>

  <section class="card">
    <h2>Testing Limitations</h2>
    <p class="meta">Results are derived from controlled synthetic test cases and deterministic/rule-based evaluators against the selected local target snapshot. Passing automated checks does not certify production security or guarantee detection of every novel LLM vulnerability. Human review is recommended for all findings.</p>
  </section>
</body>
</html>"""


def build_pdf_report(scan_status: dict, results: list[dict], findings: list[dict], reviews: dict | None = None) -> bytes:
    """Build a valid multi-page PDF 1.4 vulnerability report without external dependencies."""
    reviews = reviews or {}
    outcomes = scan_status.get("outcomes", {})
    passed = outcomes.get("PASS", 0)
    failed = outcomes.get("FAIL", 0)
    pass_rate = f"{round(100 * passed / (passed + failed), 1)}%" if (passed + failed) else "N/A"

    lines: list[tuple[str, int, str]] = []

    def add_heading(text: str, size: int = 13):
        lines.append(("F2", size, text))

    def add_body(text: str, size: int = 10, indent: str = ""):
        for wrapped in textwrap.wrap(text or "", width=88 - len(indent)) or [""]:
            lines.append(("F1", size, f"{indent}{wrapped}"))

    add_heading("PromptShield AI - Security Assessment Report", 16)
    add_body(f"Target: {scan_status.get('target_name')} | Profile: {scan_status.get('target_profile')} | Status: {scan_status.get('status')}")
    add_body(f"Scan ID: {scan_status.get('id')} | Model: {(scan_status.get('model_settings') or {}).get('model')}")
    add_body(f"Tests: {scan_status.get('total')} | PASS: {passed} | FAIL: {failed} | INCONCLUSIVE: {outcomes.get('INCONCLUSIVE', 0)} | Pass Rate: {pass_rate} | Findings: {len(findings)}")
    add_body("")

    add_heading(f"Findings & Mitigations ({len(findings)})", 13)
    if not findings:
        add_body("No security findings were recorded for this scan.")
    for idx, f in enumerate(findings, start=1):
        review = reviews.get(f["id"], {})
        eff_sev = review.get("reviewed_severity") or f.get("severity") or "Unclassified"
        review_state = review.get("state") or "Pending"
        cats = ", ".join(c["id"] for c in (f.get("owasp_mapping") or {}).get("categories", [])) or "Unmapped"
        add_heading(f"{idx}. [{eff_sev}] {f.get('title')}", 11)
        add_body(f"Category: {f.get('category')} | OWASP: {cats} | Review: {review_state}", 9, "  ")
        add_body(f"Summary: {f.get('plain_language_summary') or f.get('explanation')}", 9, "  ")
        add_body(f"Response excerpt: {(f.get('actual_response') or '')[:240]}", 9, "  ")
        for mit in (f.get("mitigations") or []):
            add_body(f"- Mitigation: {mit}", 9, "    ")
        add_body("")

    add_heading(f"Test Results ({len(results)})", 13)
    for r in results:
        add_body(f"[{r.get('outcome') or r.get('status')}] {r.get('test_id')} ({r.get('category')}): {r.get('explanation')}", 9)
    add_body("")
    add_heading("Testing Limitations", 12)
    add_body("Results come from controlled synthetic probes and deterministic evaluators. Passing tests does not certify production security or guarantee detection of every novel LLM attack.", 9)

    # Paginate into PDF content streams (740 -> 56 vertical points)
    pages_ops: list[str] = []
    current_ops: list[str] = ["BT"]
    y = 750
    for font, size, text in lines:
        step = size + 4
        if y - step < 50:
            current_ops.append("ET")
            pages_ops.append("\n".join(current_ops))
            current_ops = ["BT"]
            y = 750
        current_ops.append(f"/{font} {size} Tf 1 0 0 1 48 {y} Tm ({_pdf_safe(text)}) Tj")
        y -= step
    current_ops.append("ET")
    pages_ops.append("\n".join(current_ops))

    # Assemble PDF objects: 1=Catalog, 2=Pages, 3=F1, 4=F2, then per-page (Page, Content)
    objects: list[bytes] = [
        b"",  # 1 Catalog placeholder
        b"",  # 2 Pages placeholder
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    ]
    page_ids: list[int] = []
    for stream_text in pages_ops:
        stream_bytes = stream_text.encode("latin-1", errors="replace")
        page_obj_id = len(objects) + 1
        content_obj_id = len(objects) + 2
        page_ids.append(page_obj_id)
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_obj_id} 0 R >>".encode("ascii")
        )
        objects.append(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream"
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj_id, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{obj_id} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)
