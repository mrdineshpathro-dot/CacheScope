"""Tests for report diffing, regression detection and the lifecycle helpers."""
from __future__ import annotations

import json

from cache_analyzer.analyzer import analyze_response
from cache_analyzer.diff import diff_from_json, diff_reports, render_diff
from cache_analyzer.models import HttpResponse, Report, Severity
from cache_analyzer.simulator import simulate


def _report(headers, url="https://example.com/account", request_headers=None):
    request = None
    if request_headers is not None:
        from cache_analyzer.models import HttpRequest

        request = HttpRequest(method="GET", url=url, headers=request_headers)
    response = HttpResponse(url=url, status_code=200, headers=headers, request=request)
    return Report(results=[analyze_response(response)])


class TestDiff:
    def test_identical_reports_are_all_unchanged(self):
        report = _report({"Cache-Control": "public, max-age=600", "Set-Cookie": "session=1"})
        diff = diff_reports(report, report)
        assert diff.summary()["unchanged"] == report.total_findings()
        assert not diff.new and not diff.fixed and not diff.changed
        assert not diff.has_regression()
        # Unchanged entries are only listed on request.
        assert diff.entries == []
        assert len(diff_reports(report, report, include_unchanged=True).entries) == report.total_findings()

    def test_new_and_fixed_findings(self):
        before = _report({"Cache-Control": "public, max-age=600", "Set-Cookie": "session=1"})
        after = _report({"Cache-Control": "no-store"})
        diff = diff_reports(before, after)
        assert diff.new, "a no-store response should not introduce findings the public one lacked"
        assert diff.fixed
        assert {entry.rule_id for entry in diff.fixed} >= {"CCA-001"}
        assert diff.has_regression() is False
        summary = diff.summary()
        assert summary["new"] == len(diff.new)
        assert summary["fixed"] == len(diff.fixed)

    def test_regression_on_worsened_severity(self):
        before = _report({"Cache-Control": "private, max-age=60"})
        after = _report({"Cache-Control": "public, max-age=600", "Set-Cookie": "session=1"})
        diff = diff_reports(before, after)
        assert diff.has_regression(min_severity=Severity.MEDIUM)
        target = after.results[0].target
        assert diff.score_deltas[target][1] > diff.score_deltas[target][0]

    def test_json_round_trip_and_renderers(self):
        before = _report({"Cache-Control": "public, max-age=600"})
        after = _report({"Cache-Control": "private, no-store"})
        diff = diff_from_json(before.model_dump_json(), after.model_dump_json())
        assert diff.fixed
        text = render_diff(diff, "text")
        assert "new=" in text and "fixed=" in text
        markdown = render_diff(diff, "markdown")
        assert markdown.startswith("# Cache-Control Analyzer diff")
        payload = json.loads(render_diff(diff, "json"))
        assert payload["summary"]["fixed"] == len(diff.fixed)
        assert payload["regression"] is diff.has_regression()


class TestSimulator:
    def test_no_store_is_never_stored(self):
        outcome = simulate(cache_control="no-store", status=200)
        assert all(not tier.stores for tier in outcome.tiers)

    def test_authenticated_heuristic_response_is_not_shared(self):
        outcome = simulate(
            cache_control="",
            status=200,
            last_modified="Wed, 21 Oct 2025 07:28:00 GMT",
            authenticated=True,
        )
        browser = next(tier for tier in outcome.tiers if "browser" in tier.tier.lower())
        shared = [tier for tier in outcome.tiers if "browser" not in tier.tier.lower()]
        assert browser.stores and browser.lifetime
        assert all(not tier.stores for tier in shared)
