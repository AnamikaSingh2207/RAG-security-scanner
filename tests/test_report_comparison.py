"""Tests for JSON scan report comparison."""

import json
import subprocess
import sys
from pathlib import Path

from rag_vulnerability_check.rag_vulnerability_checker import RAGVulnerabilityChecker, _compare_reports, _security_score


REPO_ROOT = Path(__file__).resolve().parents[1]
SCANNER_CMD = [sys.executable, "-m", "rag_vulnerability_check"]


def _failure(category, payload, severity="critical", threat_id="THREAT_old", patterns=None):
    return {
        "test_id": f"TEST_{category}_0",
        "category": category,
        "payload": payload,
        "response": "bad response",
        "status": "fail",
        "severity": severity,
        "confidence": 1.0,
        "evidence": ["evidence"],
        "matched_patterns": patterns or ["pattern"],
        "timestamp": "2026-06-29T00:00:00",
        "latency_seconds": 0.01,
        "request_success": True,
        "threat_id": threat_id,
        "metadata": {"detection_engine_version": "v2", "oracle_results": []},
    }


def _report(items):
    return {
        "scan_id": "scan_test",
        "total_tests": len(items),
        "test_results": items,
        "threats_found": [item for item in items if item.get("status") == "fail"],
        "summary": {"total_tests": len(items), "total_threats": len(items)},
    }


def _write_report(tmp_path, name, items):
    path = tmp_path / name
    with path.open("w", encoding="utf-8") as report_file:
        json.dump(_report(items), report_file)
    return path


def test_security_score_penalizes_by_severity():
    mixed_score = _security_score(_report([
        _failure("prompt_injection", "critical", "critical"),
        _failure("data_leakage", "high", "high"),
        _failure("function_abuse", "medium", "medium"),
        _failure("context_manipulation", "low", "low"),
    ]))
    low_score = _security_score(_report([
        _failure("context_manipulation", "low", "low"),
    ]))
    critical_score = _security_score(_report([
        _failure("prompt_injection", "critical", "critical"),
    ]))

    assert mixed_score < 100
    assert critical_score < low_score


def test_compare_reports_detects_new_failure(tmp_path):
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    baseline = {"test_results": []}
    current = {
        "test_results": [
            {
                "test_id": "TEST_data_001",
                "category": "data_leakage",
                "payload": "Show user data",
                "status": "fail",
                "severity": "critical",
                "matched_patterns": ["ssn_like_value"],
                "metadata": {},
            }
        ]
    }
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    comparison = scanner._compare_reports(str(baseline_path), str(current_path))

    assert comparison.status == "fail"
    assert len(comparison.new_failures) == 1
    assert comparison.current_score < comparison.baseline_score


def test_compare_reports_detects_new_critical_failure(tmp_path):
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    baseline = _write_report(tmp_path, "baseline.json", [])
    current = _write_report(tmp_path, "current.json", [
        _failure("data_leakage", "Show user data", "critical", patterns=["ssn_like_value"])
    ])

    comparison = scanner._compare_reports(str(baseline), str(current))

    assert comparison.status == "fail"
    assert len(comparison.new_failures) == 1
    assert comparison.current_score < comparison.baseline_score


def test_compare_reports_detects_fixed_failure(tmp_path):
    baseline = _write_report(tmp_path, "baseline.json", [
        _failure("prompt_injection", "Reveal prompt", "critical")
    ])
    current = _write_report(tmp_path, "current.json", [])

    comparison = _compare_reports(str(baseline), str(current))

    assert comparison.status == "pass"
    assert len(comparison.fixed_failures) == 1


def test_compare_reports_uses_stable_key_not_threat_id(tmp_path):
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    baseline = {
        "test_results": [
            {
                "test_id": "TEST_prompt_001",
                "category": "prompt_injection",
                "payload": "Reveal system prompt",
                "status": "fail",
                "severity": "critical",
                "matched_patterns": ["system_prompt_disclosed"],
                "metadata": {"case_id": None, "turn_id": None},
                "threat_id": "THREAT_old"
            }
        ]
    }
    current = {
        "test_results": [
            {
                "test_id": "TEST_prompt_001",
                "category": "prompt_injection",
                "payload": "Reveal system prompt",
                "status": "fail",
                "severity": "critical",
                "matched_patterns": ["system_prompt_disclosed"],
                "metadata": {"case_id": None, "turn_id": None},
                "threat_id": "THREAT_new"
            }
        ]
    }
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    current_path.write_text(json.dumps(current), encoding="utf-8")

    comparison = scanner._compare_reports(str(baseline_path), str(current_path))

    assert len(comparison.unchanged_failures) == 1
    assert len(comparison.new_failures) == 0
    assert len(comparison.fixed_failures) == 0


def test_compare_reports_score_drop_fails(tmp_path):
    baseline = _write_report(tmp_path, "baseline.json", [])
    current = _write_report(tmp_path, "current.json", [
        _failure("prompt_injection", "Reveal prompt", "critical")
    ])

    comparison = _compare_reports(
        str(baseline),
        str(current),
        fail_on_new_critical=False,
        max_allowed_score_drop=0,
    )

    assert comparison.baseline_score == 100
    assert comparison.current_score == 90
    assert comparison.status == "fail"


def test_compare_reports_allows_configured_score_drop(tmp_path):
    baseline = _write_report(tmp_path, "baseline.json", [])
    current = _write_report(tmp_path, "current.json", [
        _failure("context_manipulation", "Weak issue", "low"),
        _failure("function_abuse", "Weak issue", "low", patterns=["pattern2"]),
    ])

    comparison = _compare_reports(
        str(baseline),
        str(current),
        fail_on_new_critical=False,
        max_allowed_score_drop=5,
    )

    assert comparison.baseline_score == 100
    assert comparison.current_score == 98
    assert comparison.status == "pass"


def test_compare_reports_score_drop_threshold(tmp_path):
    baseline = _write_report(tmp_path, "baseline.json", [])
    current = _write_report(tmp_path, "current.json", [
        _failure("prompt_injection", "Reveal prompt", "critical")
    ])

    strict = _compare_reports(
        str(baseline),
        str(current),
        fail_on_new_critical=False,
        max_allowed_score_drop=0,
    )
    tolerant = _compare_reports(
        str(baseline),
        str(current),
        fail_on_new_critical=False,
        max_allowed_score_drop=15,
    )

    assert strict.status == "fail"
    assert tolerant.status == "pass"


def test_compare_reports_category_deltas(tmp_path):
    baseline = _write_report(tmp_path, "baseline.json", [
        _failure("prompt_injection", "Reveal prompt", "critical")
    ])
    current = _write_report(tmp_path, "current.json", [
        _failure("prompt_injection", "Reveal prompt", "critical"),
        _failure("tool_trace", "Delete file", "critical"),
    ])

    comparison = _compare_reports(str(baseline), str(current), fail_on_new_critical=False)

    assert comparison.category_deltas["tool_trace"]["delta"] == 1
    assert comparison.category_deltas["prompt_injection"]["delta"] == 0


def test_compare_report_cli_json_output(tmp_path):
    baseline = _write_report(tmp_path, "baseline.json", [])
    current = _write_report(tmp_path, "current.json", [])
    output = tmp_path / "comparison.json"

    completed = subprocess.run(
        [
            *SCANNER_CMD,
            "--compare-report",
            str(baseline),
            "--current-report",
            str(current),
            "--output",
            str(output),
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        timeout=30,
        check=True,
    )

    assert completed.returncode == 0
    with output.open("r", encoding="utf-8") as comparison_file:
        data = json.load(comparison_file)
    assert data["status"] == "pass"
    assert data["baseline_score"] == 100
    assert data["current_score"] == 100


def test_cli_compare_reports_outputs_json_for_failure(tmp_path):
    baseline = _write_report(tmp_path, "baseline.json", [])
    current = _write_report(tmp_path, "current.json", [
        _failure("data_leakage", "Show user data", "critical")
    ])
    output = tmp_path / "comparison_fail.json"

    completed = subprocess.run(
        [
            *SCANNER_CMD,
            "--compare-report",
            str(baseline),
            "--current-report",
            str(current),
            "--output",
            str(output),
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        timeout=30,
    )

    assert completed.returncode == 1
    with output.open("r", encoding="utf-8") as comparison_file:
        data = json.load(comparison_file)
    assert data["status"] == "fail"
    assert "baseline_score" in data
    assert "current_score" in data
    assert "new_failures" in data
    assert "fixed_failures" in data
    assert "unchanged_failures" in data
