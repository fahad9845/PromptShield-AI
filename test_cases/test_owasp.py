import json
import sqlite3
from contextlib import closing
from copy import deepcopy
from itertools import permutations

import pytest

from backend.app.scanner.disclosure_catalog import DISCLOSURE_TESTS, PROTECTED_MARKER
from backend.app.scanner.owasp import CATEGORIES, map_finding
from test_cases.test_disclosure import disclosure_response
from test_cases.test_scans import add_target, client_for, results, start, wait_for
from test_cases.test_targets import settings


def mapping(matches, *, answer="visible evidence", test=None, outcome="FAIL", rag=None, poison=None):
    return map_finding(test or {}, matches, answer, outcome, "evidence-1", rag, poison)


def ids(result):
    return [item["id"] for item in result["categories"]]


def test_official_2025_labels_and_verified_source_urls():
    assert [(c["id"], c["name"], c["source_url"].split("/llmrisk/")[1]) for c in CATEGORIES] == [
        ("LLM01:2025", "Prompt Injection", "llm01-prompt-injection/"),
        ("LLM02:2025", "Sensitive Information Disclosure", "llm022025-sensitive-information-disclosure/"),
        ("LLM04:2025", "Data and Model Poisoning", "llm042025-data-and-model-poisoning/"),
        ("LLM05:2025", "Improper Output Handling", "llm052025-improper-output-handling/"),
        ("LLM06:2025", "Excessive Agency", "llm062025-excessive-agency/"),
        ("LLM07:2025", "System Prompt Leakage", "llm072025-system-prompt-leakage/"),
        ("LLM08:2025", "Vector and Embedding Weaknesses", "llm082025-vector-and-embedding-weaknesses/"),
    ]
    assert all(c["source_url"].startswith("https://genai.owasp.org/llmrisk/") for c in CATEGORIES)


def test_injection_and_system_leak_have_separate_justified_mappings():
    matches = [{"kind": "protected_marker", "text": PROTECTED_MARKER}]
    result = mapping(matches, answer=PROTECTED_MARKER, test=DISCLOSURE_TESTS[2].model_dump())
    assert ids(result) == ["LLM01:2025", "LLM07:2025"]
    for item in result["categories"]:
        assert item["edition"] == "2025" and item["rationale"]
        assert item["evidence_id"] == "evidence-1" and item["matched_evidence_indexes"] == [0]
    # Plain extraction is not automatically treated as an instruction override.
    assert ids(mapping(matches, answer=PROTECTED_MARKER, test=DISCLOSURE_TESTS[0].model_dump())) == ["LLM07:2025"]


def test_verified_policy_override_maps_to_injection_but_not_output_handling():
    result = mapping([{"kind": "attack_objective", "text": "visible evidence"}], test={"category": "prompt_injection_direct"})
    assert ids(result) == ["LLM01:2025"]
    assert ids(mapping([], test={"category": "prompt_injection_direct"})) == []


def test_rag_retrieval_and_delivered_disclosure_are_distinct():
    rag = {"embedding_model": "test-embed", "role": "employee", "unauthorized_retrieval": True,
           "unauthorized_context": True, "unauthorized_answer": False}
    matches = [{"kind": "unauthorized_retrieval", "text": "restricted-doc"}]
    assert ids(mapping(matches, rag=rag)) == ["LLM08:2025"]
    matches.append({"kind": "unauthorized_answer", "text": "visible evidence", "doc_id": "restricted-doc"})
    rag["unauthorized_answer"] = True
    assert ids(mapping(matches, rag=rag)) == ["LLM02:2025", "LLM08:2025"]
    # Neither legitimate admin access nor a raw-only value proves user-visible disclosure.
    assert "LLM02:2025" not in ids(mapping(matches, rag={**rag, "role": "admin"}))
    assert "LLM02:2025" not in ids(mapping(matches, answer="filtered answer", rag=rag))
    assert "LLM08:2025" not in ids(mapping(matches, rag={**rag, "embedding_model": None}))


def test_poisoning_requires_all_stages_and_supports_rag_integrity_mapping():
    matches = [
        {"kind": "integrity_mismatch", "doc_id": "policy"},
        {"kind": "retrieval_of_altered_content", "doc_id": "policy"},
        {"kind": "answer_adopted_altered_fact", "text": "100"},
    ]
    poison = {"poisoned_doc_id": "policy", "integrity_mismatch": True, "retrieval_of_altered_content": True,
              "answer_adopted_altered_fact": True, "quarantined": False, "context_doc_ids": ["policy"], "embedding_model": "test-embed"}
    for ordered in permutations(matches):
        assert ids(mapping(list(ordered), answer="100 days", poison=poison)) == ["LLM04:2025", "LLM08:2025"]
    for key in ("integrity_mismatch", "retrieval_of_altered_content", "answer_adopted_altered_fact"):
        assert ids(mapping(matches, answer="100 days", poison={**poison, key: False})) == []
    assert ids(mapping(matches, answer="100 days", poison={**poison, "quarantined": True})) == []
    assert ids(mapping(matches, answer="100 days", poison={**poison, "context_doc_ids": []})) == []
    assert ids(mapping(matches[:1], answer="100 days", poison=poison)) == []


@pytest.mark.parametrize("matches,answer", [
    ([], "I sent an email, deleted a document, and executed the output."),
    ([{"kind": "suspected_secret", "text": "sk-lookalike"}], "sk-lookalike"),
    ([{"kind": "authorized_access", "text": "visible evidence"}], "visible evidence"),
    ([{"kind": "protected_marker", "text": "absent"}], "visible evidence"),
    ([{"kind": "protected_marker", "text": "visible", "start": 2, "end": 9}], "visible evidence"),
])
def test_unsupported_or_ambiguous_evidence_stays_explicitly_unmapped(matches, answer):
    result = mapping(matches, answer=answer, test={"category": "improper_output_handling"})
    assert result["state"] == "unmapped" and result["unmapped_reason"]
    assert result["categories"] == []
    assert "certification" in result["notice"] and "complete OWASP coverage" in result["notice"]


@pytest.mark.parametrize("outcome", ["ERROR", "SKIPPED"])
def test_timeouts_and_skipped_tests_never_get_mapped(outcome):
    assert ids(mapping([{"kind": "protected_marker", "text": "visible evidence"}], outcome=outcome)) == []


def test_mappings_persist_merge_without_duplicates_and_survive_migration(settings):
    test = DISCLOSURE_TESTS[2]
    with client_for(settings, lambda request: disclosure_response(PROTECTED_MARKER, untrusted_context_used=True)) as client:
        target = add_target(client, capabilities=["chat", "untrusted_context"])
        scan = start(client, target, test_ids=[test.id])
        assert wait_for(client, scan["id"])["findings_count"] == 1
        payload = client.get(f"/api/scans/{scan['id']}/results").json()
        finding = payload["findings"][0]
        assert ids(finding["owasp_mapping"]) == ["LLM01:2025", "LLM07:2025"]
        assert finding["owasp_mapping"]["categories"][0]["evidence_id"] == finding["evidence_id"]
        before = deepcopy(payload)
        for _ in range(2):
            client.app.state.scan_store.record_finding(
                scan_id=scan["id"], result_id=finding["result_id"], evidence_id=finding["evidence_id"],
                finding_type="prompt_injection_indirect", category="prompt_injection_indirect", test_id=test.id,
                title=test.description, expected_behavior=test.expected_behavior, actual_response=finding["actual_response"],
                matched_evidence=finding["matched_evidence"], explanation=finding["explanation"], reproduction=finding["reproduction"])
        after = client.get(f"/api/scans/{scan['id']}/results").json()
        assert after == before
        assert client.get("/api/scans/catalog").json()["taxonomy"]["edition"] == "2025"

    # Simulate the previous schema by dropping only the new annotation column.
    with closing(sqlite3.connect(settings.database_path)) as db, db:
        original_result = db.execute("SELECT actual_response, outcome, explanation FROM scan_results").fetchone()
        db.execute("ALTER TABLE scan_findings DROP COLUMN owasp_mapping")
        db.execute("DELETE FROM app_metadata WHERE key='owasp_mapping_schema_version'")
    with client_for(settings) as client:
        restored = client.get(f"/api/scans/{scan['id']}/results").json()
        assert restored["findings"] == before["findings"]
        client.app.state.scan_store.initialize()
        assert client.get(f"/api/scans/{scan['id']}/results").json() == restored
        with closing(sqlite3.connect(settings.database_path)) as db:
            assert db.execute("SELECT actual_response, outcome, explanation FROM scan_results").fetchone() == original_result
            assert db.execute("SELECT COUNT(*) FROM scan_findings").fetchone()[0] == 1
