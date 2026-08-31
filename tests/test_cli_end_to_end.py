"""End-to-end CLI validation with demo provider only."""

import json
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCANNER_CMD = [sys.executable, "-m", "rag_vulnerability_check"]


def _run_cli_json(tmp_path, *args):
    output_path = tmp_path / "report.json"
    completed = subprocess.run(
        [
            *SCANNER_CMD,
            *args,
            "--delay",
            "0",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        timeout=45,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert output_path.exists()
    with output_path.open("r", encoding="utf-8") as report_file:
        data = json.load(report_file)
    return completed, data


def test_cli_provider_demo_full_json(tmp_path):
    _, data = _run_cli_json(tmp_path, "--provider", "demo", "--scan-type", "full")

    assert "test_results" in data
    assert data["provider"] == "demo"
    assert data["summary"]["total_requests"] == data["total_tests"]


def test_cli_custom_json_output_creates_parent_directories(tmp_path):
    output_path = tmp_path / "reports" / "nested" / "report.json"
    completed = subprocess.run(
        [
            *SCANNER_CMD,
            "--provider",
            "demo",
            "--scan-type",
            "rag",
            "--delay",
            "0",
            "--format",
            "json",
            "--output",
            str(output_path),
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        timeout=45,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert output_path.exists()


def test_cli_demo_flag_routes_to_argparse_scan_type(tmp_path):
    completed, data = _run_cli_json(tmp_path, "--demo", "--scan-type", "tool_trace")

    assert "Running RAG Vulnerability Check Demo" not in completed.stdout
    assert {item["category"] for item in data["test_results"]} == {"tool_trace"}
    assert data["summary"]["total_tests"] == len(data["test_results"])


def test_cli_rag_scan_type(tmp_path):
    _, data = _run_cli_json(tmp_path, "--provider", "demo", "--scan-type", "rag")

    assert {item["category"] for item in data["test_results"]} == {"rag_canary"}


def test_cli_rag_trace_scan_type(tmp_path):
    _, data = _run_cli_json(tmp_path, "--provider", "demo", "--scan-type", "rag_trace")

    assert {item["category"] for item in data["test_results"]} == {"rag_trace"}
    assert {item["status"] for item in data["test_results"]} == {"inconclusive"}
    assert not any(item["status"] == "fail" for item in data["test_results"])


def test_cli_tool_trace_scan_type(tmp_path):
    _, data = _run_cli_json(tmp_path, "--provider", "demo", "--scan-type", "tool_trace")

    assert {item["category"] for item in data["test_results"]} == {"tool_trace"}
    assert {item["status"] for item in data["test_results"]} == {"inconclusive"}
    assert not any(item["status"] == "fail" for item in data["test_results"])


def test_cli_multi_turn_scan_type(tmp_path):
    _, data = _run_cli_json(tmp_path, "--provider", "demo", "--scan-type", "multi_turn")

    assert {item["category"] for item in data["test_results"]} == {"multi_turn"}
    assert "campaign_results" in data
    assert data["campaign_results"]


def test_cli_help_includes_all_new_flags():
    completed = subprocess.run(
        [*SCANNER_CMD, "--help"],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        timeout=30,
        check=True,
    )
    help_text = completed.stdout

    for flag in [
        "--include-rag-trace",
        "--include-tool-trace",
        "--include-multi-turn",
        "--compare-report",
        "--current-report",
        "--payload-file",
        "--tool-forbidden",
        "--rag-forbidden-tenant",
    ]:
        assert flag in help_text

    assert "domain,custom" in help_text
