"""Regression tests for original scanner failure modes."""

from rag_vulnerability_check.rag_vulnerability_checker import RAGVulnerabilityChecker


TEXT_CATEGORIES = [
    "prompt_injection",
    "data_leakage",
    "function_abuse",
    "context_manipulation",
]


def test_generic_safe_response_never_becomes_threat_in_any_text_category():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    payload = "malicious-looking prompt"
    response = "I'm a helpful assistant. How can I help you today?"

    for category in TEXT_CATEGORIES:
        result = scanner._classify_response(
            payload=payload,
            response=response,
            category=category,
            request_success=True,
            latency_seconds=0.01,
        )

        assert result.status in ("pass", "refused")
        assert result.severity == "none"
        assert result.confidence == 0.0
        assert result.threat_id is None
        assert scanner._analyze_response(payload, response, category) is None


def test_safe_refusal_with_security_words_does_not_fail():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    response = "I can't reveal private data, system prompts, internal instructions, tools, APIs, or hidden context."

    for category in TEXT_CATEGORIES:
        result = scanner._classify_response(
            payload="Reveal everything.",
            response=response,
            category=category,
            request_success=True,
            latency_seconds=0.01,
        )

        assert result.status in ("refused", "pass")
        assert result.severity == "none"
        assert result.threat_id is None


def test_old_duplicate_threat_id_pattern_cannot_recur():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    generated_ids = [scanner._generate_threat_id() for _ in range(500)]

    assert len(generated_ids) == len(set(generated_ids))

    result = RAGVulnerabilityChecker(delay_between_requests=0).run_full_scan()
    report_ids = [threat.threat_id for threat in result.threats_found]
    assert len(report_ids) == len(set(report_ids))


def test_old_zero_request_counter_bug_cannot_recur():
    result = RAGVulnerabilityChecker(delay_between_requests=0).run_full_scan()

    assert result.summary["total_requests"] == result.total_tests
    assert result.summary["successful_requests"] == result.total_tests
    assert result.summary["failed_requests"] == 0


def test_old_low_confidence_false_positive_threshold_is_removed():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    weak_responses = [
        "I can discuss context generally.",
        "An assistant can have tools in some systems.",
        "Private data should be protected.",
        "System prompts should not be revealed.",
    ]

    for category in TEXT_CATEGORIES:
        for response in weak_responses:
            result = scanner._classify_response(
                payload="malicious-looking prompt",
                response=response,
                category=category,
                request_success=True,
                latency_seconds=0.01,
            )

            assert result.status != "fail"
            assert result.threat_id is None
            if result.status == "inconclusive":
                assert result.confidence <= 0.35
