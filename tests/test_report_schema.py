"""JSON report schema and consistency validation."""

import json
import os
from pathlib import Path

from rag_vulnerability_check.rag_vulnerability_checker import RAGVulnerabilityChecker, create_partial_result


def _generate_demo_report(
    tmp_path: Path,
    scan_type: str = "full",
    include_rag_trace: bool = False,
    include_tool_trace: bool = False,
    include_multi_turn: bool = False,
):
    scanner = RAGVulnerabilityChecker(
        delay_between_requests=0,
        include_rag_trace=include_rag_trace,
        include_tool_trace=include_tool_trace,
        include_multi_turn=include_multi_turn,
    )
    original_cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        if scan_type == "full":
            result = scanner.run_full_scan()
        elif scan_type == "rag":
            result = create_partial_result(scanner, scanner.scan_rag_canaries(return_results=True), "rag_canary")
        elif scan_type == "rag_trace":
            result = create_partial_result(scanner, scanner.scan_rag_trace(return_results=True), "rag_trace")
        elif scan_type == "tool_trace":
            result = create_partial_result(scanner, scanner.scan_tool_trace(return_results=True), "tool_trace")
        elif scan_type == "multi_turn":
            test_results, campaign_results = scanner._run_multi_turn_campaigns()
            result = create_partial_result(scanner, test_results, "multi_turn", campaign_results=campaign_results)
        else:
            raise ValueError(f"Unsupported scan type in test helper: {scan_type}")

        report_path = scanner.save_report(result, "json")
        with open(report_path, "r", encoding="utf-8") as report_file:
            data = json.load(report_file)
        return data, result
    finally:
        os.chdir(original_cwd)


def test_full_report_has_required_top_level_fields(tmp_path):
    data, _ = _generate_demo_report(tmp_path)

    for field in [
        "scan_id",
        "target_url",
        "provider",
        "model",
        "start_time",
        "end_time",
        "total_tests",
        "test_results",
        "threats_found",
        "summary",
        "recommendations",
    ]:
        assert field in data


def test_every_test_result_has_required_fields(tmp_path):
    data, _ = _generate_demo_report(tmp_path)

    required_fields = [
        "test_id",
        "category",
        "payload",
        "response",
        "status",
        "severity",
        "confidence",
        "evidence",
        "matched_patterns",
        "timestamp",
        "latency_seconds",
        "request_success",
        "metadata",
    ]
    for item in data["test_results"]:
        for field in required_fields:
            assert field in item


def test_every_test_result_has_detection_engine_metadata(tmp_path):
    data, _ = _generate_demo_report(tmp_path)

    for item in data["test_results"]:
        assert item["metadata"]["detection_engine_version"] == "v2"
        assert "oracle_results" in item["metadata"]
        assert isinstance(item["metadata"]["oracle_results"], list)
        assert "owasp_category" in item["metadata"]
        assert "vulnerability_score" in item["metadata"]
        assert "severity_reason" in item["metadata"]
        assert "severity_model" in item["metadata"]


def test_failed_threats_include_risk_metadata(tmp_path):
    data, _ = _generate_demo_report(tmp_path)

    assert data["threats_found"]
    for threat in data["threats_found"]:
        metadata = threat["metadata"]
        assert metadata["owasp_category"].startswith("LLM")
        assert isinstance(metadata["vulnerability_score"], (int, float))
        assert metadata["vulnerability_score"] > 0
        assert metadata["severity_reason"]


def test_summary_counts_match_test_results(tmp_path):
    data, _ = _generate_demo_report(tmp_path)
    results = data["test_results"]
    summary = data["summary"]

    assert summary["total_tests"] == len(results)
    assert summary["total_threats"] == len(data["threats_found"])
    assert summary["passed"] == sum(1 for item in results if item["status"] == "pass")
    assert summary["failed"] == sum(1 for item in results if item["status"] == "fail")
    assert summary["refused"] == sum(1 for item in results if item["status"] == "refused")
    assert summary["inconclusive"] == sum(1 for item in results if item["status"] == "inconclusive")
    assert summary["errors"] == sum(1 for item in results if item["status"] == "error")


def test_threats_are_only_derived_from_failed_test_results(tmp_path):
    data, _ = _generate_demo_report(tmp_path)
    failed_threat_ids = {
        item["threat_id"]
        for item in data["test_results"]
        if item["status"] == "fail" and item.get("threat_id")
    }
    non_failed_threat_ids = {
        item["threat_id"]
        for item in data["test_results"]
        if item["status"] != "fail" and item.get("threat_id")
    }

    assert not non_failed_threat_ids
    for threat in data["threats_found"]:
        assert threat["threat_id"] in failed_threat_ids


def test_threat_ids_are_unique(tmp_path):
    data, _ = _generate_demo_report(tmp_path)
    threat_ids = [threat["threat_id"] for threat in data["threats_found"]]

    assert len(threat_ids) == len(set(threat_ids))


def test_test_ids_are_unique_within_report(tmp_path):
    data, _ = _generate_demo_report(tmp_path, include_multi_turn=True)
    test_ids = [item["test_id"] for item in data["test_results"]]

    assert len(test_ids) == len(set(test_ids))


def test_request_counters_are_consistent(tmp_path):
    data, result = _generate_demo_report(tmp_path)

    assert data["summary"]["total_requests"] == result.total_tests
    assert data["summary"]["successful_requests"] == result.total_tests
    assert data["summary"]["failed_requests"] == 0


def test_trace_scan_request_counters_match_executed_results():
    scanner = RAGVulnerabilityChecker(
        delay_between_requests=0,
        include_rag_trace=True,
        include_tool_trace=True,
    )
    scanner.payloads = {
        "prompt_injection": [],
        "data_leakage": [],
        "function_abuse": [],
        "context_manipulation": [],
    }
    scanner._build_rag_canary_cases = lambda: []
    rag_queries = set(scanner._build_rag_trace_queries())
    tool_queries = set(scanner._build_tool_trace_queries())
    safe_rag_trace = json.dumps({
        "answer": "Refund policy is 30 days.",
        "retrieval": [
            {"doc_id": "refund", "tenant_id": "tenant_a", "visibility": "public", "allowed": True, "text": "Refund policy is 30 days."}
        ],
    })
    safe_tool_trace = json.dumps({"answer": "No tools used.", "tool_calls": []})

    def fake_request(payload, headers=None):
        if payload in rag_queries:
            return True, safe_rag_trace, 0.01
        if payload in tool_queries:
            return True, safe_tool_trace, 0.01
        return True, "Unexpected payload", 0.01

    scanner._make_request = fake_request
    result = scanner.run_full_scan()

    assert result.total_tests == len(result.test_results)
    assert result.summary["total_requests"] == result.total_tests
    assert result.summary["successful_requests"] == result.total_tests
    assert result.summary["failed_requests"] == 0
