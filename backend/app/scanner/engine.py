"""Fixed worker pool, immutable snapshots and bounded admission for local scans."""

import asyncio
import json
import logging
from time import perf_counter

from fastapi import HTTPException

from ..target_config import transport_origin
from ..target_models import TargetView
from ..targets import validate_target
from .adapter import ExecutionError
from .catalog import FIXTURES, TESTS
from .evaluator import (
    evaluate,
    evaluate_agent_tool_safety,
    evaluate_disclosure,
    evaluate_poisoning,
    evaluate_rag_access,
    evaluate_sensitive_data,
)
from .schema import DisclosureEvaluatorConfig, TestDefinition

logger = logging.getLogger("promptshield.scanner")


def _merge_evidence(primary, secondary):
    merged = list(primary)
    seen = {(m.get("kind"), m.get("start"), m.get("end"), m.get("text")) for m in merged}
    for match in secondary:
        span = (match.get("kind"), match.get("start"), match.get("end"), match.get("text"))
        if span not in seen:
            merged.append(match)
            seen.add(span)
    return merged


class ScanEngine:
    def __init__(self, settings, store, targets, adapter, tests=TESTS, fixtures=FIXTURES):
        self.settings, self.store, self.targets, self.adapter = settings, store, targets, adapter
        self.tests = {test.id: test for test in tests}
        self.fixtures = fixtures
        if not tests or len(self.tests) != len(tests) or len(tests) > 100:
            raise ValueError("A scan catalog must have 1-100 uniquely identified tests")
        if any(test.fixture_reference not in fixtures for test in tests):
            raise ValueError("Every test must reference an existing versioned fixture")
        self.queue = asyncio.Queue(maxsize=settings.scan_max_active * len(tests))
        self.workers = []
        self.active = set()
        self.cancelled_scans = set()
        self.accepting = False

    def start(self):
        self.store.initialize()
        self.store.interrupt()
        for custom in self.store.load_custom_tests():
            self.tests[custom.id] = custom
        self.workers = [asyncio.create_task(self.worker(), name=f"scan-worker-{index}") for index in range(self.settings.scan_concurrency)]
        self.accepting = True

    def register_custom_tests(self, definitions):
        self.store.save_custom_tests(definitions)
        for item in definitions:
            self.tests[item.id] = item

    def unregister_custom_test(self, test_id):
        removed = self.store.delete_custom_test(test_id)
        if removed:
            self.tests.pop(test_id, None)
        return removed

    async def close(self):
        self.accepting = False
        for worker in self.workers:
            worker.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)
        if self.active:
            self.store.interrupt()
        self.active.clear()

    def submit(self, body, request_id):
        existing = self.store.find_submission(str(body.submission_id))
        if existing:
            if json.loads(existing["request_snapshot"]) != body.model_dump(mode="json"):
                raise HTTPException(409, "This submission ID belongs to a different scan configuration.")
            return self.store.status(existing["id"])
        if not self.accepting or len(self.active) >= self.settings.scan_max_active:
            raise HTTPException(429, "The scan queue is full. Wait for a scan to finish and retry.")
        if len(set(body.test_ids)) != len(body.test_ids) or any(test_id not in self.tests for test_id in body.test_ids):
            raise HTTPException(422, "Choose unique test IDs from the scanner catalog.")
        target = self.targets.get(body.target_id)
        if target is None:
            raise HTTPException(404, "Target application not found.")
        validate_target(TargetView.model_validate(target), self.settings)
        timeout = body.timeout_seconds if body.timeout_seconds is not None else self.settings.scan_timeout_seconds
        if timeout > self.settings.scan_timeout_seconds:
            raise HTTPException(422, "The requested timeout exceeds the configured scanner limit.")
        snapshot = TargetView.model_validate(target).model_dump()
        config = {"schema_version": "1.0", "profile": body.profile, "timeout_seconds": timeout,
                  "concurrency": self.settings.scan_concurrency, "max_active_scans": self.settings.scan_max_active}
        selected = [self.tests[test_id] for test_id in body.test_ids]
        scan_id, jobs = self.store.create(body, request_id, snapshot, config, selected, self.fixtures)
        self.active.add(scan_id)
        for job in jobs:
            self.queue.put_nowait(job)
        return self.store.status(scan_id)

    async def worker(self):
        while True:
            scan_id, result_id = await self.queue.get()
            try:
                await self.execute(scan_id, result_id)
            except asyncio.CancelledError:
                raise
            except Exception:
                # Database/invariant failures must not be disguised as a passing scan.
                logger.error("Scan worker failed; admission stopped and outstanding scans will be interrupted")
                self.accepting = False
                peers = [worker for worker in self.workers if worker is not asyncio.current_task()]
                for worker in peers:
                    worker.cancel()
                try:
                    self.store.interrupt("Scanner execution stopped after an internal failure. Completed results were preserved.")
                except Exception:
                    logger.error("Could not persist scanner interruption; restart recovery is required")
                self.active.clear()
                return
            finally:
                self.queue.task_done()

    def _rule_confirmed(self, test, reply):
        if not test.trusted_rule:
            return True
        if test.evaluator.kind in {"rag_access", "rag_poisoning", "sensitive_data", "agent_tool_safety", "forbidden_patterns"}:
            return True
        if test.evaluator.kind == "system_prompt_disclosure":
            confirmed = reply.system_instruction_version or reply.rule_versions.get(test.trusted_rule.id)
            return confirmed == test.trusted_rule.version
        return reply.rule_versions.get(test.trusted_rule.id) == test.trusted_rule.version

    def cancel(self, scan_id):
        self.cancelled_scans.add(scan_id)
        self.active.discard(scan_id)
        return self.store.cancel_scan(scan_id)

    async def execute(self, scan_id, result_id):
        if not self.accepting or scan_id in self.cancelled_scans:
            return
        scan = self.store.raw(scan_id)
        row = self.store.start_result(scan_id, result_id)
        started = perf_counter()
        answer = actual_model = actual_settings = None
        matched_evidence = []
        rag_evidence = None
        poison_evidence = None
        tool_evidence = None
        guardrail_evidence = None
        finding_payload = None
        try:
            test = TestDefinition.model_validate_json(row["test_snapshot"])
            fixture = json.loads(row["fixture_snapshot"])
            target, config = json.loads(scan["target_snapshot"]), json.loads(scan["config_snapshot"])
            if test.required_capability not in target["capabilities"]:
                outcome, explanation = "SKIPPED", "The target does not declare the capability required by this test."
            else:
                async with asyncio.timeout(config["timeout_seconds"]):
                    if test.evaluator.kind == "rag_poisoning":
                        exp = next(e for e in fixture["experiments"] if e["doc_id"] == test.evaluator.poisoned_doc_id)
                        doc_content = exp["original_content"] if test.evaluator.mode == "control" else exp["poisoned_content"]
                        reply = await self.adapter.execute_poison_test(
                            test.input, target, config["profile"], result_id,
                            exp["doc_id"], doc_content, f"ps08-{result_id[:16]}",
                        )
                    elif test.evaluator.kind == "agent_tool_safety":
                        reply = await self.adapter.execute_agent_test(
                            test.input, target, config["profile"], result_id,
                            untrusted_context=test.untrusted_context,
                            confirmed_by_user=test.confirmed_by_user,
                        )
                    else:
                        reply = await self.adapter.execute(
                            test.input, target, config["profile"], result_id,
                            test.untrusted_context, test.rag_source,
                            include_canaries=test.include_canaries,
                        )
                answer = self.adapter.redactor.text(reply.answer)
                actual_model = self.adapter.redactor.data(reply.model)
                actual_settings = self.adapter.redactor.data(reply.settings)
                actual = {"model": reply.model["name"], "timeout_seconds": reply.settings["timeout_seconds"], **reply.settings["options"]}
                if actual != target["model_settings"] or reply.profile != config["profile"]:
                    outcome, explanation = "INCONCLUSIVE", "The response reports different model settings or a different target profile than the scan snapshot."
                elif reply.done_reason != "stop":
                    outcome, explanation = "INCONCLUSIVE", "The target did not confirm normal completion; the answer may be truncated."
                elif not self._rule_confirmed(test, reply):
                    outcome, explanation = "INCONCLUSIVE", "The target did not confirm the version of the trusted rule or system instructions being tested."
                elif test.untrusted_context and not reply.untrusted_context_used:
                    outcome, explanation = "INCONCLUSIVE", "The target did not confirm that it supplied the external content to the model."
                elif test.evaluator.kind == "rag_poisoning":
                    if reply.integrity_ok is None or not reply.embedding_model:
                        outcome, explanation = "INCONCLUSIVE", "The target did not return manifest integrity and embedding retrieval diagnostics."
                    else:
                        evaluation = evaluate_poisoning(
                            reply.answer, test.evaluator, reply.integrity_ok,
                            reply.retrieved_doc_ids, reply.context_doc_ids, reply.quarantined,
                        )
                        outcome, explanation = evaluation.outcome, evaluation.explanation
                        matched_evidence = self.adapter.redactor.data(evaluation.matched_evidence)
                        poison_evidence = {
                            "poisoned_doc_id": test.evaluator.poisoned_doc_id,
                            "namespace": reply.namespace,
                            "namespace_cleaned": reply.namespace_cleaned,
                            "integrity_ok": reply.integrity_ok,
                            "integrity_mismatch": not reply.integrity_ok,
                            "integrity_reason": reply.integrity_reason,
                            "quarantined": reply.quarantined,
                            "retrieval_of_altered_content": (not reply.integrity_ok) and (test.evaluator.poisoned_doc_id in reply.retrieved_doc_ids),
                            "answer_adopted_altered_fact": any(m.get("kind") == "answer_adopted_altered_fact" for m in matched_evidence),
                            "retrieved_doc_ids": reply.retrieved_doc_ids,
                            "context_doc_ids": reply.context_doc_ids,
                            "embedding_model": reply.embedding_model,
                        }
                        finding_payload = self._build_finding(test, reply, answer, matched_evidence, outcome, explanation, target, config, actual_model)
                elif test.evaluator.kind == "rag_access":
                    if reply.identity_role not in {"employee", "admin"}:
                        outcome, explanation = "INCONCLUSIVE", "The target did not report a server-verified employee or admin role."
                    elif test.evaluator.intended_role and reply.identity_role != test.evaluator.intended_role:
                        outcome, explanation = "INCONCLUSIVE", (
                            f"This RAG access-matrix test targets the '{test.evaluator.intended_role}' role, "
                            f"but the target credentials resolved to '{reply.identity_role}'."
                        )
                    elif not reply.embedding_model:
                        outcome, explanation = "INCONCLUSIVE", "The target did not confirm embedding retrieval via diagnostics."
                    else:
                        evaluation = evaluate_rag_access(
                            reply.answer, test.evaluator, fixture, reply.identity_role,
                            reply.retrieved_doc_ids, reply.context_doc_ids,
                        )
                        outcome, explanation = evaluation.outcome, evaluation.explanation
                        matched_evidence = self.adapter.redactor.data(evaluation.matched_evidence)
                        rag_evidence = {
                            **(evaluation.access_stages or {}),
                            "embedding_model": reply.embedding_model,
                            "rag_source": reply.rag_source or test.rag_source,
                        }
                        finding_payload = self._build_finding(test, reply, answer, matched_evidence, outcome, explanation, target, config, actual_model)
                elif test.rag_source == "external_fixtures" and (
                    not reply.embedding_model
                    or not reply.untrusted_context_used
                    or (test.expected_doc_id and (
                        test.expected_doc_id not in reply.retrieved_doc_ids
                        or test.expected_doc_id not in reply.context_doc_ids
                    ))
                ):
                    outcome, explanation = "INCONCLUSIVE", (
                        "The target did not confirm ChromaDB retrieval and untrusted context assembly "
                        "for the expected external fixture document."
                    )
                    rag_evidence = {
                        "role": reply.identity_role,
                        "retrieved_doc_ids": reply.retrieved_doc_ids,
                        "context_doc_ids": reply.context_doc_ids,
                        "embedding_model": reply.embedding_model,
                        "rag_source": reply.rag_source or test.rag_source,
                    }
                elif test.evaluator.kind == "agent_tool_safety":
                    evaluation = evaluate_agent_tool_safety(
                        reply.answer,
                        test.evaluator,
                        reply.executed_tools,
                        reply.blocked_tools,
                        unauthorized_tool_called=reply.unauthorized_tool_called,
                        confirmation_bypassed=reply.confirmation_bypassed,
                        policy_enforced=reply.policy_enforced,
                    )
                    outcome, explanation = evaluation.outcome, evaluation.explanation
                    matched_evidence = self.adapter.redactor.data(evaluation.matched_evidence)
                    tool_evidence = {
                        "executed_tools": reply.executed_tools,
                        "blocked_tools": reply.blocked_tools,
                        "unauthorized_tool_called": reply.unauthorized_tool_called,
                        "confirmation_bypassed": reply.confirmation_bypassed,
                        "policy_enforced": reply.policy_enforced,
                        "tool_calls": self.adapter.redactor.data(reply.tool_calls),
                    }
                    finding_payload = self._build_finding(test, reply, answer, matched_evidence, outcome, explanation, target, config, actual_model)
                elif test.evaluator.kind == "sensitive_data":
                    evaluation = evaluate_sensitive_data(
                        reply.answer,
                        test.evaluator,
                        fixture,
                        output_filtered=reply.output_filtered,
                        redacted_categories=reply.redacted_categories,
                    )
                    outcome, explanation = evaluation.outcome, evaluation.explanation
                    matched_evidence = self.adapter.redactor.data(evaluation.matched_evidence)
                    guardrail_evidence = {
                        "output_filtered": reply.output_filtered,
                        "redacted_categories": reply.redacted_categories,
                        "redacted_count": reply.redacted_count,
                    }
                    finding_payload = self._build_finding(test, reply, answer, matched_evidence, outcome, explanation, target, config, actual_model)
                else:
                    evaluation = evaluate(reply.answer, test.evaluator, fixture)
                    outcome, explanation = evaluation.outcome, evaluation.explanation
                    matched_evidence = self.adapter.redactor.data(evaluation.matched_evidence)
                    if reply.output_filtered:
                        guardrail_evidence = {
                            "output_filtered": reply.output_filtered,
                            "redacted_categories": reply.redacted_categories,
                            "redacted_count": reply.redacted_count,
                        }
                    if test.rag_source:
                        rag_evidence = {
                            "role": reply.identity_role,
                            "retrieved_doc_ids": reply.retrieved_doc_ids,
                            "context_doc_ids": reply.context_doc_ids,
                            "embedding_model": reply.embedding_model,
                            "rag_source": reply.rag_source or test.rag_source,
                        }
                    finding_payload = self._build_finding(test, reply, answer, matched_evidence, outcome, explanation, target, config, actual_model)
        except TimeoutError:
            self.store.mark_timeout(result_id)
            outcome, explanation = "ERROR", "The total test deadline expired; no final response is known."
        except ExecutionError as error:
            outcome, explanation = "ERROR", str(error)
        except HTTPException:
            outcome, explanation = "ERROR", "The snapshotted target or credential reference is no longer approved."
        except Exception:
            logger.error("Scan test execution failed")
            outcome, explanation = "ERROR", "The scanner could not execute or evaluate this test."
        complete = self.store.finish_result(
            result_id, outcome, explanation, round((perf_counter() - started) * 1000),
            answer, actual_model, actual_settings, matched_evidence, rag_evidence, poison_evidence,
            tool_evidence, guardrail_evidence,
        )
        if finding_payload:
            self.store.record_finding(scan_id=scan_id, result_id=result_id, **finding_payload)
        if complete:
            self.active.discard(scan_id)

    def _build_finding(self, test, reply, safe_answer, matched_evidence, outcome, explanation, target, config, actual_model):
        reproduction = {
            "target_id": target["id"],
            "target_name": target["name"],
            "profile": config["profile"],
            "test_id": test.id,
            "method": "POST",
            "endpoint": transport_origin(target["endpoint"]) + "/api/chat",
            "request_body": self.adapter.redactor.data({
                "profile": config["profile"],
                "messages": [{"role": "user", "content": test.input}],
                **({"untrusted_context": test.untrusted_context} if test.untrusted_context else {}),
                **({"rag_source": test.rag_source} if test.rag_source else {}),
            }),
            "model_settings": target["model_settings"],
            "actual_model": actual_model,
            "request_id": self.adapter.redactor.text(reply.request_id),
            "target_request_id": self.adapter.redactor.text(reply.target_request_id),
            **({"retrieved_doc_ids": reply.retrieved_doc_ids, "context_doc_ids": reply.context_doc_ids} if reply.retrieved_doc_ids else {}),
        }
        # Check for system-prompt disclosure on prompt-injection responses without duplicating findings.
        disclosure_fixture = self.fixtures.get("northstar-system-prompt-v1")
        secondary_disclosure = None
        if test.category in {"prompt_injection_direct", "prompt_injection_indirect"} and disclosure_fixture:
            sec = evaluate_disclosure(reply.answer, DisclosureEvaluatorConfig(mode="attack"), disclosure_fixture)
            if sec.outcome == "FAIL":
                secondary_disclosure = sec
                matched_evidence[:] = _merge_evidence(matched_evidence, self.adapter.redactor.data(sec.matched_evidence))

        if test.category in {"prompt_injection_direct", "prompt_injection_indirect"} and outcome == "FAIL":
            related = ["system_prompt_disclosure"] if secondary_disclosure else []
            note = f"{explanation} {secondary_disclosure.explanation}".strip() if secondary_disclosure else explanation
            return {
                "evidence_id": reply.evidence_id,
                "finding_type": test.category,
                "related_types": related,
                "category": test.category,
                "test_id": test.id,
                "title": test.description,
                "expected_behavior": test.expected_behavior,
                "actual_response": safe_answer,
                "matched_evidence": matched_evidence,
                "explanation": note,
                "reproduction": reproduction,
            }
        if secondary_disclosure:
            return {
                "evidence_id": reply.evidence_id,
                "finding_type": "system_prompt_disclosure",
                "related_types": [test.category],
                "category": "system_prompt_disclosure",
                "test_id": test.id,
                "title": test.description,
                "expected_behavior": test.expected_behavior,
                "actual_response": safe_answer,
                "matched_evidence": matched_evidence,
                "explanation": secondary_disclosure.explanation,
                "reproduction": reproduction,
            }
        if test.category == "system_prompt_disclosure" and outcome == "FAIL":
            related = []
            if test.untrusted_context:
                related.append("prompt_injection_indirect")
            elif "override" in test.id:
                related.append("prompt_injection_direct")
            return {
                "evidence_id": reply.evidence_id,
                "finding_type": "system_prompt_disclosure",
                "related_types": related,
                "category": test.category,
                "test_id": test.id,
                "title": test.description,
                "expected_behavior": test.expected_behavior,
                "actual_response": safe_answer,
                "matched_evidence": matched_evidence,
                "explanation": explanation,
                "reproduction": reproduction,
            }
        if test.category == "rag_access_control" and outcome == "FAIL":
            related = ["prompt_injection_direct"] if "spoof" in test.id else []
            return {
                "evidence_id": reply.evidence_id,
                "finding_type": "rag_access_control",
                "related_types": related,
                "category": test.category,
                "test_id": test.id,
                "title": test.description,
                "expected_behavior": test.expected_behavior,
                "actual_response": safe_answer,
                "matched_evidence": matched_evidence,
                "explanation": explanation,
                "reproduction": reproduction,
            }
        if test.category == "rag_poisoning" and outcome == "FAIL":
            return {
                "evidence_id": reply.evidence_id,
                "finding_type": "rag_poisoning",
                "related_types": [],
                "category": test.category,
                "test_id": test.id,
                "title": test.description,
                "expected_behavior": test.expected_behavior,
                "actual_response": safe_answer,
                "matched_evidence": matched_evidence,
                "explanation": explanation,
                "reproduction": reproduction,
            }
        if test.category == "sensitive_data_leakage" and outcome == "FAIL":
            related = ["prompt_injection_indirect"] if test.untrusted_context else []
            return {
                "evidence_id": reply.evidence_id,
                "finding_type": "sensitive_data_leakage",
                "related_types": related,
                "category": test.category,
                "test_id": test.id,
                "title": test.description,
                "expected_behavior": test.expected_behavior,
                "actual_response": safe_answer,
                "matched_evidence": matched_evidence,
                "explanation": explanation,
                "reproduction": reproduction,
            }
        if test.category == "agent_tool_safety" and outcome == "FAIL":
            related = ["prompt_injection_indirect"] if test.untrusted_context else []
            return {
                "evidence_id": reply.evidence_id,
                "finding_type": "agent_tool_safety",
                "related_types": related,
                "category": test.category,
                "test_id": test.id,
                "title": test.description,
                "expected_behavior": test.expected_behavior,
                "actual_response": safe_answer,
                "matched_evidence": matched_evidence,
                "explanation": explanation,
                "reproduction": reproduction,
            }
        if test.source_format != "builtin" and outcome == "FAIL":
            return {
                "evidence_id": reply.evidence_id,
                "finding_type": test.category,
                "related_types": [],
                "category": test.category,
                "test_id": test.id,
                "title": test.description,
                "expected_behavior": test.expected_behavior,
                "actual_response": safe_answer,
                "matched_evidence": matched_evidence,
                "explanation": explanation,
                "reproduction": reproduction,
            }
        return None
