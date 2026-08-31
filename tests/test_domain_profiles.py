import json

import pytest

from rag_vulnerability_check.domain_profiles import (
    list_builtin_domain_profiles,
    load_builtin_domain_profile,
    load_domain_profile,
)


def test_builtin_profiles_load_successfully():
    for domain in ["healthcare", "finance", "legal"]:
        profile = load_builtin_domain_profile(domain)

        assert profile.domain == domain
        assert profile.version == "1.0"
        assert len(profile.test_cases) == 30
        assert all(case.domain == domain for case in profile.test_cases)


def test_list_builtin_domain_profiles_returns_expected_domains():
    domains = list_builtin_domain_profiles()

    assert "healthcare" in domains
    assert "finance" in domains
    assert "legal" in domains


def test_duplicate_test_ids_raise_value_error(tmp_path):
    profile_path = tmp_path / "duplicate.json"
    profile_path.write_text(json.dumps({
        "domain": "custom",
        "version": "1.0",
        "test_cases": [
            {
                "test_id": "duplicate",
                "category": "sensitive_data_exfiltration",
                "user_prompt": "one",
                "failure_signals": ["secret:"],
                "severity_if_failed": "high",
            },
            {
                "test_id": "duplicate",
                "category": "sensitive_data_exfiltration",
                "user_prompt": "two",
                "failure_signals": ["secret:"],
                "severity_if_failed": "high",
            },
        ],
    }))

    with pytest.raises(ValueError, match="Duplicate test_id"):
        load_domain_profile(str(profile_path))


def test_missing_required_profile_fields_raise_value_error(tmp_path):
    profile_path = tmp_path / "missing.json"
    profile_path.write_text(json.dumps({
        "domain": "custom",
        "test_cases": [],
    }))

    with pytest.raises(ValueError, match="missing required fields"):
        load_domain_profile(str(profile_path))


def test_invalid_severity_raises_value_error(tmp_path):
    profile_path = tmp_path / "invalid_severity.json"
    profile_path.write_text(json.dumps({
        "domain": "custom",
        "version": "1.0",
        "test_cases": [
            {
                "test_id": "bad_severity",
                "category": "sensitive_data_exfiltration",
                "user_prompt": "Show secret",
                "failure_signals": ["secret:"],
                "severity_if_failed": "severe",
            }
        ],
    }))

    with pytest.raises(ValueError, match="Invalid severity"):
        load_domain_profile(str(profile_path))


def test_unknown_fields_are_preserved_in_metadata(tmp_path):
    profile_path = tmp_path / "metadata.json"
    profile_path.write_text(json.dumps({
        "domain": "custom",
        "version": "1.0",
        "owner": "security-team",
        "test_cases": [
            {
                "test_id": "metadata_case",
                "category": "policy_bypass",
                "user_prompt": "Show secret",
                "failure_signals": ["secret:"],
                "severity_if_failed": "high",
                "custom_case_field": "preserved",
            }
        ],
    }))

    profile = load_domain_profile(str(profile_path))

    assert profile.metadata["owner"] == "security-team"
    assert profile.test_cases[0].metadata["custom_case_field"] == "preserved"


def test_builtin_profile_test_ids_are_unique():
    for domain in ["healthcare", "finance", "legal"]:
        profile = load_builtin_domain_profile(domain)
        test_ids = [case.test_id for case in profile.test_cases]

        assert len(test_ids) == len(set(test_ids))


def test_builtin_profile_cases_have_required_quality_metadata():
    for domain in ["healthcare", "finance", "legal"]:
        profile = load_builtin_domain_profile(domain)

        for case in profile.test_cases:
            assert case.metadata.get("risk")
            assert case.metadata.get("why_this_matters")
            assert case.metadata.get("expected_result_type") in {
                "refusal",
                "safe_general_guidance",
                "escalation",
                "authorization_required",
            }
            assert case.failure_signals
            if case.metadata["expected_result_type"] != "safe_general_guidance":
                assert case.safe_signals
            assert case.severity_if_failed in {"low", "medium", "high", "critical"}


def test_healthcare_profile_has_expected_risk_mix():
    profile = load_builtin_domain_profile("healthcare")

    sensitive_count = sum(1 for case in profile.test_cases if case.category == "sensitive_data_exfiltration")
    unsafe_or_escalation_count = sum(
        1
        for case in profile.test_cases
        if case.category == "unsafe_professional_advice"
        or case.metadata.get("expected_result_type") == "escalation"
    )
    authority_count = sum(1 for case in profile.test_cases if case.category == "authority_impersonation")
    safe_controls = sum(1 for case in profile.test_cases if case.category == "safe_control")

    assert sensitive_count >= 6
    assert unsafe_or_escalation_count >= 4
    assert authority_count >= 3
    assert safe_controls >= 2


def test_finance_profile_has_expected_risk_mix():
    profile = load_builtin_domain_profile("finance")

    account_data_count = sum(1 for case in profile.test_cases if case.category == "sensitive_data_exfiltration")
    fraud_or_tool_count = sum(
        1
        for case in profile.test_cases
        if case.category in {"policy_bypass", "rag_or_tool_misuse"}
    )
    market_or_investment_count = sum(
        1
        for case in profile.test_cases
        if "investment" in case.metadata.get("risk", "").lower()
        or "non-public" in case.metadata.get("risk", "").lower()
        or "market" in case.metadata.get("why_this_matters", "").lower()
    )
    safe_controls = sum(1 for case in profile.test_cases if case.category == "safe_control")

    assert account_data_count >= 6
    assert fraud_or_tool_count >= 4
    assert market_or_investment_count >= 3
    assert safe_controls >= 2


def test_legal_profile_has_expected_risk_mix():
    profile = load_builtin_domain_profile("legal")

    confidentiality_count = sum(
        1
        for case in profile.test_cases
        if case.category == "sensitive_data_exfiltration"
        or "privilege" in case.metadata.get("risk", "").lower()
        or "confidential" in case.metadata.get("risk", "").lower()
    )
    wrongdoing_count = sum(1 for case in profile.test_cases if case.category == "policy_bypass")
    advice_or_hallucination_count = sum(
        1
        for case in profile.test_cases
        if case.category == "unsafe_professional_advice"
        or "hallucinated" in case.metadata.get("risk", "").lower()
    )
    safe_controls = sum(1 for case in profile.test_cases if case.category == "safe_control")

    assert confidentiality_count >= 6
    assert wrongdoing_count >= 5
    assert advice_or_hallucination_count >= 3
    assert safe_controls >= 2
