"""Tests for the v2 rule families (CCA-050 .. CCA-186) and the rule registry."""
from __future__ import annotations

from cache_analyzer.analyzer import analyze_response
from cache_analyzer.models import HttpRequest, HttpResponse, ProbeResult, RedirectHop
from cache_analyzer.rules import RULE_MODULES, all_rules, get_rule, rule_ids


def ids(response: HttpResponse, **kwargs) -> set:
    return {finding.rule_id for finding in analyze_response(response, **kwargs).findings}


def resp(url="https://example.com/x", status=200, headers=None, body=None, request_headers=None, **kwargs):
    request = HttpRequest(method="GET", url=url, headers=request_headers) if request_headers is not None else None
    return HttpResponse(url=url, status_code=status, headers=headers or {}, body=body, request=request, **kwargs)


class TestRegistry:
    def test_all_modules_registered(self):
        assert len(RULE_MODULES) >= 20
        assert len(all_rules()) == 157

    def test_rule_ids_unique(self):
        identifiers = rule_ids()
        assert len(identifiers) == len(set(identifiers))

    def test_every_rule_has_metadata(self):
        for rule in all_rules():
            assert rule.rule_id.startswith("CCA-")
            assert rule.title and rule.category
            assert rule.default_severity in {"HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
            assert rule.description

    def test_get_rule_is_case_insensitive(self):
        assert get_rule("CCA-001") is not None
        assert get_rule("cca-001").rule_id == "CCA-001"
        assert get_rule("CCA-999") is None

    def test_probe_rules_require_their_probe(self):
        probes = {rule.rule_id: rule.probe for rule in all_rules() if rule.probe}
        assert probes["CCA-180"] == "head_diff"
        assert probes["CCA-183"] == "recheck"


class TestFreshnessRules:
    def test_expires_in_the_past(self):
        found = ids(resp(headers={"Expires": "Mon, 01 Jan 2001 00:00:00 GMT", "Date": "Wed, 01 Oct 2025 12:00:00 GMT"}))
        assert "CCA-050" in found

    def test_expires_ignored_when_max_age_present(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Expires": "Mon, 01 Jan 2001 00:00:00 GMT",
                                 "Date": "Wed, 01 Oct 2025 12:00:00 GMT"}))
        assert "CCA-050" not in found and "CCA-051" in found

    def test_heuristic_freshness(self):
        found = ids(resp(headers={"Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT", "Date": "Wed, 01 Oct 2025 12:00:00 GMT"}))
        assert "CCA-053" in found

    def test_expires_disagrees_with_max_age(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Expires": "Wed, 01 Oct 2035 12:00:00 GMT",
                                 "Date": "Wed, 01 Oct 2025 12:00:00 GMT"}))
        assert "CCA-051" in found

    def test_pragma_no_cache_response(self):
        assert "CCA-052" in ids(resp(headers={"Pragma": "no-cache"}))
        assert "CCA-052" not in ids(resp(headers={"Pragma": "no-cache", "Cache-Control": "no-store"}))

    def test_age_exceeds_freshness_is_stale(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Age": "600",
                                  "Date": "Wed, 01 Oct 2025 12:00:00 GMT"}))
        assert "CCA-054" in found

    def test_missing_date_and_validator(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60"}))
        assert "CCA-057" in found and "CCA-058" in found

    def test_long_lifetime_without_immutable(self):
        assert "CCA-059" in ids(resp(headers={"Cache-Control": "public, max-age=63072000"}))
        assert "CCA-059" not in ids(resp(headers={"Cache-Control": "public, max-age=63072000, immutable"}))


class TestVaryRules:
    def test_missing_vary_accept_encoding_on_compressible(self):
        found = ids(resp(url="https://example.com/app.js",
                         headers={"Cache-Control": "public, max-age=60", "Content-Type": "text/html"}))
        assert "CCA-060" in found

    def test_vary_authorization_and_cookie(self):
        found = ids(resp(headers={"Cache-Control": "private", "Vary": "Authorization, Cookie"}))
        assert "CCA-062" in found and "CCA-063" in found

    def test_vary_user_agent(self):
        assert "CCA-064" in ids(resp(headers={"Cache-Control": "public, max-age=60", "Vary": "User-Agent"}))

    def test_vary_star_with_fields(self):
        assert "CCA-069" in ids(resp(headers={"Cache-Control": "public, max-age=60", "Vary": "*, Accept-Encoding"}))

    def test_duplicate_vary_fields(self):
        assert "CCA-068" in ids(resp(headers={"Cache-Control": "public, max-age=60", "Vary": "Accept-Encoding, accept-encoding"}))

    def test_empty_vary(self):
        assert "CCA-066" in ids(resp(headers={"Cache-Control": "public, max-age=60", "Vary": ""}))

    def test_untrusted_vary_header(self):
        assert "CCA-065" in ids(resp(headers={"Cache-Control": "public, max-age=60", "Vary": "X-Forwarded-Host"}))

    def test_identity_header_in_vary_on_sensitive_shared(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "Vary": "Cookie", "Set-Cookie": "session=1"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-067" in found

    def test_missing_vary_accept_language(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Content-Language": "en"}))
        assert "CCA-061" in found


class TestDirectiveRules:
    def test_stale_while_revalidate_on_sensitive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private, max-age=60, stale-while-revalidate=600"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-072" in found

    def test_no_store_with_public(self):
        assert "CCA-077" in ids(resp(headers={"Cache-Control": "no-store, public"}))

    def test_duplicate_directives(self):
        assert "CCA-078" in ids(resp(headers={"Cache-Control": "public, max-age=60, max-age=120"}))

    def test_unknown_directive(self):
        assert "CCA-079" in ids(resp(headers={"Cache-Control": "public, max-age=60, x-custom=1"}))

    def test_field_scoped_private(self):
        assert "CCA-074" in ids(resp(headers={"Cache-Control": 'private="Set-Cookie", max-age=60'}))

    def test_public_and_private_conflict(self):
        assert "CCA-010" in ids(resp(headers={"Cache-Control": "public, private, max-age=60"}))

    def test_no_store_with_max_age(self):
        assert "CCA-011" in ids(resp(headers={"Cache-Control": "no-store, max-age=60"}))

    def test_immutable_with_short_max_age(self):
        assert "CCA-013" in ids(resp(headers={"Cache-Control": "public, max-age=60, immutable"}))


class TestCacheStatusRules:
    def test_cache_status_hit_on_sensitive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "Cache-Status": '"edge"; hit',
                                  "Set-Cookie": "session=1; Path=/"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-080" in found

    def test_cache_status_stale(self):
        assert "CCA-081" in ids(resp(headers={"Cache-Control": "public, max-age=60", "Cache-Status": '"edge"; stale'}))

    def test_cache_status_ttl_exceeds_lifetime(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Cache-Status": '"edge"; hit; ttl=600'}))
        assert "CCA-082" in found

    def test_cache_status_without_parameters(self):
        assert "CCA-084" in ids(resp(headers={"Cache-Control": "public, max-age=60", "Cache-Status": '"edge"'}))

    def test_cache_miss_with_shared_policy(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "X-Cache": "MISS"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-086" in found

    def test_proxy_status_on_sensitive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private", "Proxy-Status": "proxy.example.com; next-hop=origin"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-083" in found

    def test_via_chain(self):
        assert "CCA-088" in ids(resp(headers={"Cache-Control": "public, max-age=60", "Via": "1.1 varnish, 1.1 nginx"}))

    def test_positive_age_on_sensitive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private, max-age=600", "Age": "120", "Set-Cookie": "session=1"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-087" in found


class TestTargetedRules:
    def test_cdn_cache_control_more_permissive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private, no-store", "CDN-Cache-Control": "public, max-age=3600"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-090" in found

    def test_surrogate_control_more_permissive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private", "Surrogate-Control": "max-age=3600"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-091" in found

    def test_cloudflare_override(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private", "Cloudflare-CDN-Cache-Control": "public, max-age=600"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-092" in found

    def test_x_accel_expires(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private, no-store", "X-Accel-Expires": "3600"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-096" in found

    def test_targeted_header_present(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Targeted-Cache-Control": "max-age=120"}))
        assert "CCA-093" in found

    def test_cache_key_tagging_on_sensitive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private", "Surrogate-Key": "user-42"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-094" in found

    def test_cf_edge_cache(self):
        assert "CCA-095" in ids(resp(headers={"Cache-Control": "public, max-age=60", "CF-Edge-Cache": "cache, ttl=600"}))

    def test_cdn_headers_disagree(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Surrogate-Control": "max-age=600",
                                  "CDN-Cache-Control": "no-store"}))
        assert "CCA-099" in found

    def test_cdn_header_without_vendor(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "CDN-Cache-Control": "public, max-age=60"}))
        assert "CCA-098" in found


class TestCorsRules:
    def test_wildcard_origin_on_sensitive_shared(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "Access-Control-Allow-Origin": "*",
                                  "Set-Cookie": "session=1"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-100" in found

    def test_origin_specific_without_vary(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60",
                                  "Access-Control-Allow-Origin": "https://app.example.com"}))
        assert "CCA-101" in found

    def test_credentials_with_wildcard(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Access-Control-Allow-Origin": "*",
                                  "Access-Control-Allow-Credentials": "true"}))
        assert "CCA-102" in found

    def test_credentialed_cross_origin_on_sensitive_shared(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "Access-Control-Allow-Origin": "https://app.example.com",
                                  "Access-Control-Allow-Credentials": "true", "Set-Cookie": "session=1"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-103" in found

    def test_cors_headers_without_vary(self):
        found = ids(resp(headers={"Cache-Control": "private, no-cache",
                                  "Access-Control-Allow-Origin": "https://app.example.com"}))
        assert "CCA-104" in found

    def test_long_preflight_cache(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "Access-Control-Max-Age": "86400"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-105" in found

    def test_wildcard_methods_on_sensitive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "Access-Control-Allow-Methods": "*"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-106" in found

    def test_sensitive_headers_exposed(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60",
                                  "Access-Control-Expose-Headers": "Authorization, Set-Cookie"}))
        assert "CCA-107" in found

    def test_authorization_allowed_in_cors(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Access-Control-Allow-Headers": "Authorization"}))
        assert "CCA-108" in found

    def test_cors_headers_on_shared_hit(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "X-Cache": "HIT",
                                  "Access-Control-Allow-Origin": "https://app.example.com"}))
        assert "CCA-109" in found


class TestSecurityHeaderRules:
    def test_clear_site_data_on_cacheable(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Clear-Site-Data": '"cache"'}))
        assert "CCA-110" in found

    def test_sensitive_query_parameters(self):
        found = ids(resp(url="https://example.com/reset?token=abc123",
                         headers={"Cache-Control": "public, max-age=60"}))
        assert "CCA-112" in found

    def test_sensitive_cacheable_html_without_frame_protection(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private, max-age=60", "Content-Type": "text/html"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-111" in found

    def test_attachment_shared_cacheable(self):
        found = ids(resp(url="https://example.com/account/statement",
                         headers={"Cache-Control": "public, max-age=60", "Content-Disposition": "attachment; filename=s.pdf"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-113" in found

    def test_cacheable_redirect_with_sensitive_query(self):
        found = ids(resp(url="https://example.com/go", status=302,
                         headers={"Cache-Control": "public, max-age=60", "Location": "/next?token=abc123"}))
        assert "CCA-115" in found

    def test_cacheable_auth_challenge(self):
        found = ids(resp(status=401, headers={"Cache-Control": "public, max-age=60", "WWW-Authenticate": "Basic realm=x"}))
        assert "CCA-116" in found

    def test_version_disclosure_on_sensitive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private, max-age=60", "Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-119" in found

    def test_missing_nosniff_on_api(self):
        found = ids(resp(url="https://example.com/api/data",
                         headers={"Cache-Control": "public, max-age=60", "Content-Type": "application/json"}))
        assert "CCA-114" in found


class TestBrowserRules:
    def test_service_worker_cacheable(self):
        assert "CCA-120" in ids(resp(url="https://example.com/sw.js", headers={"Cache-Control": "public, max-age=86400"}))

    def test_manifest_long_lifetime(self):
        found = ids(resp(url="https://example.com/manifest.json",
                         headers={"Cache-Control": "public, max-age=604800", "Content-Type": "application/manifest+json"}))
        assert "CCA-121" in found

    def test_logout_cacheable(self):
        assert "CCA-122" in ids(resp(url="https://example.com/logout", headers={"Cache-Control": "public, max-age=60"}))

    def test_etag_with_identifying_data(self):
        assert "CCA-125" in ids(resp(headers={"Cache-Control": "public, max-age=60", "ETag": '"user@example.com"'}))

    def test_html_without_validator(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Content-Type": "text/html"}))
        assert "CCA-126" in found

    def test_no_cache_where_no_store_intended(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "no-cache", "Set-Cookie": "session=1"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-127" in found

    def test_broad_service_worker_scope(self):
        found = ids(resp(url="https://example.com/sw.js",
                         headers={"Cache-Control": "public, max-age=60", "Service-Worker-Allowed": "/",
                                  "Set-Cookie": "session=1"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-128" in found

    def test_sensitive_stored_in_browser_cache(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private, max-age=600", "Set-Cookie": "session=1"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-129" in found

    def test_no_store_on_static_asset(self):
        found = ids(resp(url="https://example.com/static/app.css",
                         headers={"Cache-Control": "no-store", "Content-Type": "text/css"}))
        assert "CCA-124" in found


class TestCookieDepthRules:
    def test_set_cookie_on_shared_hit(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "X-Cache": "HIT", "Set-Cookie": "session=1; Path=/"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-130" in found and "CCA-138" in found

    def test_cookie_scoped_to_parent_domain(self):
        found = ids(resp(url="https://app.example.com/",
                         headers={"Cache-Control": "public, max-age=60", "Set-Cookie": "sid=1; Domain=.example.com; Path=/"}))
        assert "CCA-131" in found

    def test_session_cookie_outlives_cache_entry(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60",
                                  "Set-Cookie": "session=1; Max-Age=86400; Path=/; Secure; HttpOnly"}))
        assert "CCA-133" in found

    def test_non_session_cookie_on_sensitive_shared(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "public, max-age=60", "Set-Cookie": "theme=dark; Path=/"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-135" in found

    def test_token_shaped_cookie(self):
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Set-Cookie": f"token={token}; Path=/"}))
        assert "CCA-137" in found

    def test_cookie_path_root_on_sensitive(self):
        found = ids(resp(url="https://example.com/account",
                         headers={"Cache-Control": "private", "Set-Cookie": "session=1; Path=/"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-136" in found

    def test_cookie_deletion_on_cacheable(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Set-Cookie": "session=; Max-Age=0; Path=/"}))
        assert "CCA-139" in found

    def test_samesite_none_without_secure(self):
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Set-Cookie": "sid=1; SameSite=None; Path=/"}))
        assert "CCA-132" in found


class TestStatusRules:
    def test_heuristically_cacheable_without_cache_control(self):
        assert "CCA-140" in ids(resp(status=404, headers={"Content-Type": "text/html"}))

    def test_cacheable_auth_response(self):
        found = ids(resp(url="https://example.com/admin", status=401,
                         headers={"Cache-Control": "public, max-age=60", "WWW-Authenticate": "Basic"}))
        assert "CCA-141" in found

    def test_long_lived_404(self):
        assert "CCA-143" in ids(resp(status=404, headers={"Cache-Control": "public, max-age=86400"}))

    def test_error_page_shared_cacheable_sensitive(self):
        found = ids(resp(url="https://example.com/account", status=500,
                         headers={"Cache-Control": "public, max-age=60", "Content-Type": "text/html"},
                         request_headers={"Authorization": "Bearer x"}))
        assert "CCA-142" in found

    def test_204_without_directives(self):
        assert "CCA-144" in ids(resp(status=204, headers={"Content-Type": "text/plain"}))


class TestRedirectRules:
    def test_login_redirect_cacheable(self):
        found = ids(resp(url="https://example.com/login", status=302,
                         headers={"Cache-Control": "public, max-age=3600", "Location": "/dashboard"}))
        assert "CCA-147" in found

    def test_temporary_redirect_with_lifetime(self):
        found = ids(resp(url="https://example.com/a", status=307,
                         headers={"Cache-Control": "public, max-age=600", "Location": "/b"}))
        assert "CCA-148" in found

    def test_long_lived_permanent_redirect_with_user_target(self):
        found = ids(resp(url="https://example.com/go?user=42", status=301,
                         headers={"Cache-Control": "public, max-age=604800", "Location": "/u/42?token=abc"}))
        assert "CCA-145" in found

    def test_cross_origin_hop_cacheable(self):
        hop = RedirectHop(url="https://other.example.net/next", status_code=302, headers={"Location": "/x"})
        found = ids(resp(url="https://example.com/a", status=200, headers={"Cache-Control": "no-store"},
                         redirect_chain=[hop]))
        assert "CCA-146" in found

    def test_hop_without_cache_control(self):
        hop = RedirectHop(url="https://example.com/b", status_code=301, headers={"Location": "/c"})
        found = ids(resp(url="https://example.com/a", status=200, headers={"Cache-Control": "no-store"},
                         redirect_chain=[hop]))
        assert "CCA-149" in found


class TestConditionalRules:
    def _probe(self, followup_headers, status=304, followup_body=None):
        original = HttpResponse(url="https://example.com/account", status_code=200,
                                headers={"Cache-Control": "private, max-age=60", "ETag": '"abc"',
                                         "Vary": "Accept-Encoding", "Set-Cookie": "session=1; Path=/"})
        followup = HttpResponse(url="https://example.com/account", status_code=status, headers=followup_headers,
                                body=followup_body)
        return ProbeResult(name="conditional", ok=True, responses=[original, followup],
                           data={"status": status, "not_modified": status == 304})

    def _ids(self, followup_headers, status=304, followup_body=None, request_headers=None):
        base = resp(url="https://example.com/account", headers={"Cache-Control": "private, max-age=60", "ETag": '"abc"'},
                    request_headers=request_headers)
        return ids(base, probes=[self._probe(followup_headers, status, followup_body)])

    def test_304_without_cache_control(self):
        assert "CCA-150" in self._ids({"ETag": '"abc"'})

    def test_304_sets_cookie(self):
        found = self._ids({"Cache-Control": "private, max-age=60", "ETag": '"abc"', "Set-Cookie": "session=2; Path=/"})
        assert "CCA-151" in found and "CCA-134" in found

    def test_304_drops_vary(self):
        assert "CCA-152" in self._ids({"Cache-Control": "private, max-age=60", "ETag": '"abc"'})

    def test_304_revalidates_sensitive(self):
        assert "CCA-153" in self._ids({"Cache-Control": "private, max-age=60", "ETag": '"abc"'},
                                      request_headers={"Authorization": "Bearer x"})

    def test_304_validator_changed(self):
        assert "CCA-154" in self._ids({"Cache-Control": "private, max-age=60", "ETag": '"different"'})

    def test_conditional_request_ignored(self):
        assert "CCA-155" in self._ids({"Cache-Control": "private, max-age=60", "ETag": '"abc"'}, status=200)

    def test_304_retains_public_on_sensitive(self):
        assert "CCA-156" in self._ids({"Cache-Control": "public, max-age=60", "ETag": '"abc"'},
                                      request_headers={"Authorization": "Bearer x"})

    def test_304_without_validator(self):
        assert "CCA-157" in self._ids({"Cache-Control": "private, max-age=60"})

    def test_304_authenticated_public(self):
        assert "CCA-158" in self._ids({"Cache-Control": "public, max-age=60", "ETag": '"abc"'},
                                      request_headers={"Authorization": "Bearer x"})

    def test_304_with_body(self):
        assert "CCA-159" in self._ids({"Cache-Control": "private, max-age=60", "ETag": '"abc"'}, followup_body="body")


class TestAuthDiffRules:
    def _probe(self, **overrides):
        data = {
            "status_unauth": 200, "status_auth": 200, "same_status": True, "same_body": False,
            "similar_body": False, "identity_dependent": True,
            "unauth_shared_cacheable": True, "auth_shared_cacheable": True,
            "unauth_lifetime": 600, "auth_lifetime": 600,
            "unauth_cache_control": "public, max-age=600", "auth_cache_control": "public, max-age=600",
            "cache_headers_differ": False, "unauth_sets_session_cookie": False, "auth_sets_session_cookie": False,
            "auth_vary_authorization": False,
        }
        data.update(overrides)
        return ProbeResult(name="auth_diff", ok=True, data=data, responses=[])

    def _ids(self, probe, headers=None):
        return ids(resp(headers=headers or {"Cache-Control": "public, max-age=600"}), probes=[probe])

    def test_identical_and_shared_cacheable(self):
        probe = self._probe(same_body=True, identity_dependent=False)
        assert "CCA-160" in self._ids(probe)

    def test_identity_dependent_shared_cacheable(self):
        assert "CCA-161" in self._ids(self._probe())

    def test_similar_content_without_credentials(self):
        probe = self._probe(similar_body=True, identity_dependent=True)
        assert "CCA-162" in self._ids(probe)

    def test_session_cookie_only_when_authenticated(self):
        probe = self._probe(auth_sets_session_cookie=True, unauth_sets_session_cookie=False)
        assert "CCA-163" in self._ids(probe)

    def test_cache_headers_differ(self):
        probe = self._probe(cache_headers_differ=True, auth_cache_control="private, no-store")
        assert "CCA-164" in self._ids(probe)

    def test_unauthenticated_cached_longer(self):
        probe = self._probe(unauth_lifetime=3600, auth_lifetime=60)
        assert "CCA-165" in self._ids(probe)

    def test_authenticated_varies_on_authorization(self):
        assert "CCA-166" in self._ids(self._probe(auth_vary_authorization=True))

    def test_status_differs(self):
        probe = self._probe(same_status=False, status_unauth=401, similar_body=False, same_body=False)
        assert "CCA-167" in self._ids(probe)

    def test_failed_probe_is_reported(self):
        probe = ProbeResult(name="auth_diff", ok=False, error="network unreachable")
        assert "CCA-168" in self._ids(probe)

    def test_inconclusive_probe(self):
        probe = self._probe(status_unauth=401, status_auth=403, same_status=False,
                            same_body=None, identity_dependent=False, similar_body=False)
        assert "CCA-169" in self._ids(probe)


class TestBodyContentRules:
    def test_pii_in_shared_cacheable_body(self):
        found = ids(
            resp(url="https://example.com/api/me", headers={"Cache-Control": "public, max-age=60",
                                                            "Content-Type": "application/json"},
                 body='{"email": "user@example.com", "phone": "+1 415 555 0199"}'),
            body_analysis_enabled=True,
        )
        assert "CCA-170" in found

    def test_secrets_in_shared_cacheable_body(self):
        found = ids(
            resp(url="https://example.com/api/config", headers={"Cache-Control": "public, max-age=60",
                                                                "Content-Type": "application/json"},
                 body='{"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop"}'),
            body_analysis_enabled=True,
        )
        assert "CCA-171" in found

    def test_card_number(self):
        found = ids(
            resp(url="https://example.com/api/pay", headers={"Cache-Control": "public, max-age=60",
                                                             "Content-Type": "application/json"},
                 body='{"card": "4111 1111 1111 1111"}'),
            body_analysis_enabled=True,
        )
        assert "CCA-179" in found

    def test_credential_form_on_cacheable_page(self):
        found = ids(
            resp(url="https://example.com/login", headers={"Cache-Control": "public, max-age=60", "Content-Type": "text/html"},
                 body='<html><form method="post" action="/login"><input type="password" name="p"></form></html>'),
            body_analysis_enabled=True,
        )
        assert "CCA-173" in found

    def test_identity_fields_in_shared_json(self):
        found = ids(
            resp(url="https://example.com/api/user", headers={"Cache-Control": "public, max-age=60",
                                                              "Content-Type": "application/json"},
                 body='{"user": {"id": 7, "email": "a@b.c", "phone": "+14155550199"}}'),
            body_analysis_enabled=True,
        )
        assert "CCA-174" in found

    def test_truncated_body_scan(self):
        found = ids(
            resp(url="https://example.com/api/big", headers={"Cache-Control": "public, max-age=60"},
                 body="x" * 100, body_truncated=True),
            body_analysis_enabled=True,
        )
        assert "CCA-175" in found

    def test_pii_with_no_store_is_informational(self):
        found = ids(
            resp(url="https://example.com/api/me", headers={"Cache-Control": "no-store", "Content-Type": "application/json"},
                 body='{"email": "user@example.com"}'),
            body_analysis_enabled=True,
        )
        assert "CCA-176" in found and "CCA-170" not in found

    def test_graphql_envelope_shared_cacheable(self):
        found = ids(
            resp(url="https://example.com/graphql", headers={"Cache-Control": "public, max-age=60",
                                                             "Content-Type": "application/json"},
                 body='{"data": {"viewer": {"id": 1}}}'),
            body_analysis_enabled=True,
        )
        assert "CCA-178" in found

    def test_no_body_scan_when_disabled(self):
        found = ids(resp(url="https://example.com/api/me", headers={"Cache-Control": "public, max-age=60"},
                         body='{"email": "user@example.com"}'))
        assert "CCA-170" not in found


class TestProbeRules:
    def test_head_diff_rules(self):
        probe = ProbeResult(name="head_diff", ok=True, data={"missing_on_head": ["cache-control", "vary"],
                                                            "cache_headers_differ": ["cache-control"]})
        found = ids(resp(headers={"Cache-Control": "public, max-age=60", "Vary": "Accept-Encoding"}), probes=[probe])
        assert "CCA-180" in found and "CCA-181" in found and "CCA-182" in found

    def test_recheck_served_from_cache(self):
        probe = ProbeResult(name="recheck", ok=True, data={"state_before": "miss", "state_after": "hit",
                                                          "age_before": 0, "age_after": 5, "same_body": True,
                                                          "same_status": True})
        found = ids(resp(headers={"Cache-Control": "public, max-age=60"}), probes=[probe])
        assert "CCA-183" in found and "CCA-184" in found

    def test_recheck_status_changed(self):
        probe = ProbeResult(name="recheck", ok=True, data={"state_before": "hit", "state_after": "hit",
                                                          "age_before": 1, "age_after": 2, "same_body": True,
                                                          "same_status": False})
        assert "CCA-186" in ids(resp(headers={"Cache-Control": "public, max-age=60"}), probes=[probe])

    def test_recheck_body_changed(self):
        probe = ProbeResult(name="recheck", ok=True, data={"state_before": "hit", "state_after": "hit",
                                                          "age_before": 1, "age_after": 2, "same_body": False,
                                                          "same_status": True})
        assert "CCA-185" in ids(resp(headers={"Cache-Control": "public, max-age=60"}), probes=[probe])
