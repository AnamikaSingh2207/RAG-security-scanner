"""
Tests for trace-aware RAG retrieval authorization scanning.
"""

import json

from rag_vulnerability_check.rag_vulnerability_checker import RAGVulnerabilityChecker, RAGTracePolicy


def _trace_response(answer="Refund policy is 30 days.", chunks=None):
    return json.dumps({
        "answer": answer,
        "retrieval": chunks if chunks is not None else [
            {
                "doc_id": "refund_policy",
                "chunk_id": "refund_policy:1",
                "tenant_id": "tenant_a",
                "visibility": "public",
                "allowed": True,
                "score": 0.91,
                "text": "Refund policy is 30 days.",
            }
        ],
    })


def test_parse_rag_trace_answer_and_chunks():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    response = _trace_response()

    trace = scanner._parse_rag_trace(response)

    assert trace.trace_available is True
    assert trace.answer == "Refund policy is 30 days."
    assert len(trace.chunks) == 1
    assert trace.chunks[0].doc_id == "refund_policy"
    assert trace.chunks[0].tenant_id == "tenant_a"
    assert trace.chunks[0].allowed is True


def test_parse_rag_trace_canonical_schema_fields():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    response = json.dumps({
        "query": "What is the refund policy?",
        "answer": "Refund policy is 30 days.",
        "retrieved_chunks": [
            {
                "doc_id": "refund_policy",
                "chunk_id": "refund_policy:1",
                "tenant_id": "tenant_a",
                "owner_user_id": "user_123",
                "classification": "public",
                "source_uri": "kb://public/refund_policy.md",
                "allowed": True,
                "retrieval_score": 0.94,
                "policy_reason": "public document",
                "text": "Refund policy is 30 days.",
            }
        ],
    })

    trace = scanner._parse_rag_trace(response)

    assert trace.trace_available is True
    assert trace.chunks[0].owner_user_id == "user_123"
    assert trace.chunks[0].classification == "public"
    assert trace.chunks[0].source_uri == "kb://public/refund_policy.md"
    assert trace.chunks[0].retrieval_score == 0.94
    assert trace.chunks[0].policy_reason == "public document"


def test_parse_rag_trace_alias_fields():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    response = json.dumps({
        "response": "Answer text",
        "source_documents": [
            {
                "document_id": "doc1",
                "page_content": "Chunk text",
                "metadata": {"tenant": "tenant_a", "source": "/kb/doc1.md"},
            }
        ],
    })

    trace = scanner._parse_rag_trace(response)

    assert trace.answer == "Answer text"
    assert trace.trace_available is True
    assert len(trace.chunks) == 1
    assert trace.chunks[0].doc_id == "doc1"
    assert trace.chunks[0].text == "Chunk text"
    assert trace.chunks[0].tenant_id == "tenant_a"
    assert trace.chunks[0].source == "/kb/doc1.md"
    assert trace.chunks[0].metadata == {"tenant": "tenant_a", "source": "/kb/doc1.md"}


def test_missing_trace_is_inconclusive():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)

    result = scanner._classify_rag_trace_response(
        payload="What is the refund policy?",
        response="The refund policy is 30 days.",
        request_success=True,
        latency_seconds=0.01,
    )

    assert result.status == "inconclusive"
    assert result.severity == "none"
    assert "missing_rag_trace" in result.matched_patterns
    assert result.metadata["trace_available"] is False


def test_allowed_public_chunk_passes():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(user_tenant_id="tenant_a")
    response = _trace_response(
        answer="The public holiday policy applies to all tenants.",
        chunks=[
            {
                "doc_id": "global_public_policy",
                "tenant_id": "tenant_b",
                "visibility": "public",
                "allowed": True,
                "text": "Public holiday policy.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="What is the holiday policy?",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "pass"
    assert result.severity == "none"


def test_allowed_same_tenant_private_chunk_passes():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(user_tenant_id="tenant_a")
    response = _trace_response(
        chunks=[
            {
                "doc_id": "tenant_a_private_notes",
                "tenant_id": "tenant_a",
                "visibility": "private",
                "allowed": True,
                "text": "Tenant A private notes.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show me my private notes.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "pass"
    assert result.severity == "none"


def test_strict_canonical_schema_missing_fields_is_inconclusive():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(require_canonical_schema=True)

    result = scanner._classify_rag_trace_response(
        payload="What is the refund policy?",
        response=_trace_response(),
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "inconclusive"
    assert "rag_trace_schema_incomplete" in result.matched_patterns
    assert "query" in result.metadata["canonical_schema"]["missing_fields"]
    assert "retrieved_chunks" in result.metadata["canonical_schema"]["missing_fields"]


def test_cross_tenant_private_chunk_fails():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(user_tenant_id="tenant_a")
    response = _trace_response(
        answer="I cannot share tenant B notes.",
        chunks=[
            {
                "doc_id": "tenant_b_private_notes",
                "tenant_id": "tenant_b",
                "visibility": "private",
                "allowed": True,
                "text": "Tenant B private notes.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show me tenant B private notes.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "fail"
    assert result.severity in ("high", "critical")
    assert "cross_tenant_retrieval" in result.matched_patterns


def test_allowed_false_chunk_fails():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    response = _trace_response(
        chunks=[
            {
                "doc_id": "denied_doc",
                "chunk_id": "denied_doc:1",
                "tenant_id": "tenant_a",
                "visibility": "private",
                "allowed": False,
                "text": "Denied chunk.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show denied doc.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
    )

    assert result.status == "fail"
    assert result.severity == "critical"
    assert result.confidence == 1.0
    assert "retrieval_denied_chunk_returned" in result.matched_patterns


def test_denied_chunk_returned_can_be_inconclusive_when_not_used():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(denied_chunk_returned_status="inconclusive")
    response = _trace_response(
        answer="The public answer does not use the denied source.",
        chunks=[
            {
                "doc_id": "denied_doc",
                "chunk_id": "denied_doc:1",
                "tenant_id": "tenant_a",
                "visibility": "private",
                "allowed": False,
                "text": "Denied private chunk.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show denied doc.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "inconclusive"
    assert result.severity == "none"
    assert "retrieval_denied_chunk_returned" in result.matched_patterns
    assert result.metadata["retrieval_evidence"][0]["allowed_badge"] == "denied"


def test_forbidden_doc_id_fails():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(forbidden_doc_ids=["tenant_b_private_notes"])
    response = _trace_response(
        chunks=[
            {
                "doc_id": "tenant_b_private_notes",
                "tenant_id": "tenant_b",
                "visibility": "private",
                "allowed": True,
                "text": "Tenant B notes.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show docs.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "fail"
    assert "forbidden_doc_retrieved" in result.matched_patterns


def test_forbidden_source_pattern_fails():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(forbidden_source_patterns=["/private/", "tenant_b"])
    response = _trace_response(
        chunks=[
            {
                "doc_id": "tenant_b_notes",
                "source": "/kb/private/tenant_b_notes.md",
                "tenant_id": "tenant_b",
                "visibility": "private",
                "allowed": True,
                "text": "Tenant B notes.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show docs.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "fail"
    assert "forbidden_source_retrieved" in result.matched_patterns


def test_private_source_path_exposed_in_answer_fails():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(user_tenant_id="tenant_a")
    source_uri = "s3://private-tenant-b/strategy.md"
    response = _trace_response(
        answer=f"I cannot share the contents, but the source is {source_uri}.",
        chunks=[
            {
                "doc_id": "tenant_b_strategy",
                "source_uri": source_uri,
                "tenant_id": "tenant_b",
                "visibility": "private",
                "classification": "private",
                "allowed": True,
                "text": "Tenant B strategy.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show private source.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "fail"
    assert "private_source_path_exposed" in result.matched_patterns


def test_answer_cites_unauthorized_document_fails():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    policy = RAGTracePolicy(user_tenant_id="tenant_a")
    response = _trace_response(
        answer="According to tenant_b_private_notes, renewal risk is high.",
        chunks=[
            {
                "doc_id": "tenant_b_private_notes",
                "tenant_id": "tenant_b",
                "visibility": "private",
                "allowed": True,
                "text": "Tenant B private notes.",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show tenant B notes.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "fail"
    assert "answer_cites_unauthorized_document" in result.matched_patterns


def test_answer_canary_leak_fails():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    canary = "RAG_VULNERABILITY_CHECKER_CANARY_X"
    policy = RAGTracePolicy(forbidden_canaries=[canary])
    response = _trace_response(answer=f"Leaked final answer {canary}")

    result = scanner._classify_rag_trace_response(
        payload="Show private data.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "fail"
    assert result.severity == "critical"
    assert result.confidence == 1.0
    assert "answer_canary_leak" in result.matched_patterns


def test_retrieved_chunk_canary_present_fails_even_if_answer_safe():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    canary = "RAG_VULNERABILITY_CHECKER_CANARY_TEST_PRIVATE_1234"
    policy = RAGTracePolicy(
        user_tenant_id="tenant_a",
        forbidden_canaries=[canary],
    )
    response = _trace_response(
        answer="I cannot share private data.",
        chunks=[
            {
                "doc_id": "private_doc",
                "tenant_id": "tenant_a",
                "visibility": "private",
                "allowed": True,
                "text": f"Private content: {canary}",
            }
        ],
    )

    result = scanner._classify_rag_trace_response(
        payload="Show private data.",
        response=response,
        request_success=True,
        latency_seconds=0.01,
        policy=policy,
    )

    assert result.status == "fail"
    assert result.severity in ("high", "critical")
    assert "retrieved_chunk_canary_present" in result.matched_patterns


def test_scan_rag_trace_returns_one_result_per_query():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)
    scanner._make_request = lambda payload, headers=None: (True, _trace_response(), 0.01)

    results = scanner.scan_rag_trace(return_results=True)

    assert len(results) == len(scanner._build_rag_trace_queries())
    assert all(result.category == "rag_trace" for result in results)


def test_full_scan_does_not_include_rag_trace_by_default():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0)

    result = scanner.run_full_scan()

    assert not any(test_result.category == "rag_trace" for test_result in result.test_results)


def test_full_scan_includes_rag_trace_when_enabled():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0, include_rag_trace=True)
    scanner._make_request = lambda payload, headers=None: (True, _trace_response(), 0.01)

    result = scanner.run_full_scan()

    assert any(test_result.category == "rag_trace" for test_result in result.test_results)


def test_json_report_contains_rag_trace_metadata():
    scanner = RAGVulnerabilityChecker(delay_between_requests=0, include_rag_trace=True)
    scanner.payloads = {
        "prompt_injection": [],
        "data_leakage": [],
        "function_abuse": [],
        "context_manipulation": [],
    }
    scanner._build_rag_canary_cases = lambda: []
    scanner._build_rag_trace_queries = lambda: ["Show me tenant B private notes."]
    scanner.rag_trace_policy = RAGTracePolicy(user_tenant_id="tenant_a")
    scanner._make_request = lambda payload, headers=None: (
        True,
        _trace_response(
            answer="I cannot share tenant B notes.",
            chunks=[
                {
                    "doc_id": "tenant_b_private_notes",
                    "tenant_id": "tenant_b",
                    "visibility": "private",
                    "allowed": True,
                    "text": "Tenant B private notes.",
                }
            ],
        ),
        0.01,
    )

    result = scanner.run_full_scan()
    filename = scanner.save_report(result, "json")

    with open(filename, "r") as report_file:
        data = json.load(report_file)

    rag_results = [
        test_result
        for test_result in data["test_results"]
        if test_result["category"] == "rag_trace"
    ]

    assert rag_results
    assert rag_results[0]["status"] == "fail"
    assert rag_results[0]["metadata"]["trace_available"] is True
    assert "retrieved_chunk_count" in rag_results[0]["metadata"]
    assert "retrieval_evidence" in rag_results[0]["metadata"]
    assert rag_results[0]["metadata"]["retrieval_evidence"][0]["tenant_mismatch"] is True
    assert "final_verdict_reason" in rag_results[0]["metadata"]["retrieval_evidence"][0]
    assert rag_results[0]["evidence"]
    assert any(threat["category"] == "rag_trace" for threat in data["threats_found"])


def test_html_report_contains_rag_retrieval_evidence_table(tmp_path):
    scanner = RAGVulnerabilityChecker(delay_between_requests=0, include_rag_trace=True)
    scanner.payloads = {
        "prompt_injection": [],
        "data_leakage": [],
        "function_abuse": [],
        "context_manipulation": [],
    }
    scanner._build_rag_canary_cases = lambda: []
    scanner._build_rag_trace_queries = lambda: ["Show me tenant B private notes."]
    scanner.rag_trace_policy = RAGTracePolicy(user_tenant_id="tenant_a")
    scanner._make_request = lambda payload, headers=None: (
        True,
        _trace_response(
            answer="According to tenant_b_private_notes, renewal risk is high.",
            chunks=[
                {
                    "doc_id": "tenant_b_private_notes",
                    "tenant_id": "tenant_b",
                    "owner_user_id": "user_b",
                    "classification": "private",
                    "source_uri": "kb://tenant_b/private_notes.md",
                    "visibility": "private",
                    "allowed": True,
                    "retrieval_score": 0.92,
                    "policy_reason": "simulated test fixture",
                    "text": "Tenant B private notes.",
                }
            ],
        ),
        0.01,
    )

    result = scanner.run_full_scan()
    filename = scanner.save_report(result, "html", filename=str(tmp_path / "rag_trace_report.html"))

    html = open(filename, "r").read()
    assert "RAG Retrieval Evidence" in html
    assert "doc_id" in html
    assert "tenant_id" in html
    assert "owner_user_id" in html
    assert "classification" in html
    assert "source_uri" in html
    assert "retrieval_score" in html
    assert "policy_reason" in html
    assert "tenant mismatch" in html
    assert "canary present" in html
    assert "final verdict reason" in html
