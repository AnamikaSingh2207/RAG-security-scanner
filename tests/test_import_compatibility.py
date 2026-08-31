import subprocess
import sys
from pathlib import Path


def test_rag_vulnerability_checker_public_import_compatibility():
    from rag_vulnerability_check.rag_vulnerability_checker import (
        CampaignResult,
        Canary,
        ConversationTurn,
        CustomPayloadManager,
        DetectionVerdict,
        DomainRiskProfile,
        DomainTestCase,
        EvidenceItem,
        MultiTurnAttackCase,
        OracleResult,
        RAGCanaryCase,
        RAGIntegration,
        RAGVulnerabilityChecker,
        RAGTrace,
        RAGTracePolicy,
        ReportComparison,
        RetrievedChunk,
        ScanResult,
        SecurityThreat,
        TestResult,
        ToolCall,
        ToolPolicy,
        ToolTrace,
        _compare_reports,
        _finding_key,
        _load_scan_report,
        _security_score,
        benchmark_scan,
        create_partial_result,
        demo_scan,
        list_builtin_domain_profiles,
        load_builtin_domain_profile,
        load_domain_profile,
        main,
    )

    scanner = RAGVulnerabilityChecker(delay_between_requests=0)

    assert scanner.provider == "demo"
    assert SecurityThreat
    assert TestResult
    assert Canary
    assert RAGCanaryCase
    assert RetrievedChunk
    assert RAGTrace
    assert RAGTracePolicy
    assert ToolCall
    assert ToolTrace
    assert ToolPolicy
    assert EvidenceItem
    assert OracleResult
    assert DetectionVerdict
    assert DomainRiskProfile
    assert DomainTestCase
    assert ConversationTurn
    assert MultiTurnAttackCase
    assert CampaignResult
    assert ScanResult
    assert ReportComparison
    assert CustomPayloadManager
    assert RAGIntegration
    assert create_partial_result
    assert demo_scan
    assert benchmark_scan
    assert load_domain_profile
    assert load_builtin_domain_profile
    assert list_builtin_domain_profiles
    assert main
    assert _load_scan_report
    assert _finding_key
    assert _security_score
    assert _compare_reports


def test_cli_help_exposes_registered_scan_types_and_phase_flags():
    repo_root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-m", "rag_vulnerability_check", "--help"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0
    help_text = result.stdout

    for scan_type in [
        "full",
        "prompt",
        "data",
        "function",
        "context",
        "rag",
        "rag_trace",
        "tool_trace",
        "multi_turn",
        "domain",
    ]:
        assert scan_type in help_text

    for flag in [
        "--provider",
        "--ollama-model",
        "--domain",
        "--domain-profile",
        "--list-domains",
        "--include-rag-trace",
        "--include-tool-trace",
        "--include-multi-turn",
        "--compare-report",
        "--current-report",
    ]:
        assert flag in help_text
