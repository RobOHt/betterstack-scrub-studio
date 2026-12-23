"""Comprehensive pytest suite for betterstack-scrub-studio Python backend & parity."""
from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from python.generate_diff import generate_unified_diff
from python.scrub_errors_fixed import (
    BASE_PATTERNS,
    BS_SEP,
    EMAIL_PATTERN,
    IP_ADDRESSES,
    KEEP,
    KEY_RE,
    MARK,
    TOKEN_RE,
    TOKEN_SAFE_RE,
    build,
    parse_sentry_project_json,
)
from python.scrub_simulator import (
    ScrubOptions,
    canonical_json,
    compute_betterstack_pattern,
    evaluate_case,
    hydrate_synthetic,
    run_default_betterstack,
    run_fixed_scrub_vrl,
    run_official_scrub_errors,
    sha256_canonical,
)

OFFICIAL_SCRIPT = REPO_ROOT / "fixtures" / "official-scrub-errors.py"
FIXED_SCRIPT = REPO_ROOT / "python" / "scrub_errors_fixed.py"
DEFAULT_VRL_PATH = REPO_ROOT / "fixtures" / "default-exceptions.vrl"
DIFF_PATH = REPO_ROOT / "python" / "scrub-errors.diff"
EVAL_CASES_PATH = REPO_ROOT / "shared" / "eval-cases.json"
MANIFEST_PATH = REPO_ROOT / "shared" / "parity-manifest.json"

REQUIRED_CATEGORIES = {
    "secret_leaks",
    "false_positives",
    "deep_nesting",
    "stacktrace_vars",
    "cookies_and_urls",
    "sentry_policy",
    "grouping_stability",
    "edge_and_xss",
}

EVAL_CASES = hydrate_synthetic(json.loads(EVAL_CASES_PATH.read_text(encoding="utf-8")))
DEFAULT_VRL = DEFAULT_VRL_PATH.read_text(encoding="utf-8")


def _run_cli(script: Path, args: list[str], stdin_text: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


# ---------------------------------------------------------------------------
# 1. CLI & VRL Compiler-Safety Tests
# ---------------------------------------------------------------------------

class TestScrubErrorsFixedCLI:
    def test_basic_drop_in_run_with_default_vrl(self):
        res = _run_cli(FIXED_SCRIPT, [], DEFAULT_VRL)
        assert res.returncode == 0, res.stderr
        out = res.stdout
        assert out.startswith(MARK + "\n")
        assert f'__bs_sep = "{BS_SEP}"' in out
        assert "__bs_safe_keys = []" in out
        assert "._pattern = slice!(sha2(grouping), 0, 24)" in out
        assert out.rstrip().endswith(".")
        # No IP or email or drop blocks when flags omitted
        assert "del(.user.ip_address)" not in out
        assert "dropped = false" not in out
        assert EMAIL_PATTERN not in out

    def test_all_cli_flags_and_vrl_syntax_rules(self):
        res = _run_cli(
            FIXED_SCRIPT,
            [
                "--field", "tax_id",
                "--field", "customerCode",
                "--safe-field", "auth_provider",
                "--safe-field", "$safe_meta",
                "--pattern", r"\bINTERNAL-[0-9]{6}\b",
                "--pattern", "user's_secret=[0-9]+",
                "--ip-addresses",
                "--emails",
                "--drop", "ResizeObserver loop*",
                "--drop", "ChunkLoadError: Loading chunk*",
            ],
            DEFAULT_VRL,
        )
        assert res.returncode == 0, res.stderr
        out = res.stdout

        # Critical Rust VRL compiler rules
        assert "\\x1f" not in out
        assert "\\u" not in out
        assert "object!(__bs_flat)" not in out
        assert "object!(__f1)" not in out
        assert "object!(__f2)" not in out
        assert "for_each(__bs_flat) -> |__k, __v|" in out
        assert 'downcase(replace(__seg, r\'([a-z0-9])([A-Z])\', "$1_$2"))' in out
        # No inline if inside set!(...) argument list
        for line in out.splitlines():
            if "set!(" in line:
                assert " if " not in line, f"Inline if inside set! on line: {line}"

        # Safe keys JSON-escaped
        assert '__bs_safe_keys = ["auth_provider", "$safe_meta"]' in out

        # Custom --field normalized into KEY_RE
        assert "tax_id" in out
        assert "customer_code" in out

        # Single quotes inside custom --pattern escaped as \x27 in r'...'
        assert r"r'user\x27s_secret=[0-9]+'" in out
        assert r"r'\bINTERNAL-[0-9]{6}\b'" in out

        # All 16 base patterns + IPv4 + IPv6 + email present
        for pat in BASE_PATTERNS:
            expected_lit = "r'" + pat.replace("'", r"\x27") + "'"
            assert expected_lit in out
        for ip_pat in IP_ADDRESSES:
            assert ("r'" + ip_pat.replace("'", r"\x27") + "'") in out
        assert ("r'" + EMAIL_PATTERN + "'") in out
        assert "del(.user.ip_address)" in out

        # All 6 KEEP paths saved and restored
        for idx, path in enumerate(KEEP):
            assert f"kept_{idx} = {path}" in out
            assert f"if kept_{idx} != null {{ {path} = kept_{idx} }}" in out

        # Pass 4 drop block
        assert "dropped = false" in out
        assert "ResizeObserver loop.*" in out
        assert "ChunkLoadError: Loading chunk.*" in out
        assert "if dropped { . = null }" in out

    def test_double_run_guard_rejects_fixed_and_official_output(self):
        fixed_vrl = _run_cli(FIXED_SCRIPT, [], DEFAULT_VRL).stdout
        second_fixed = _run_cli(FIXED_SCRIPT, [], fixed_vrl)
        assert second_fixed.returncode != 0
        assert "already has the scrubbing" in second_fixed.stderr

        official_vrl = _run_cli(OFFICIAL_SCRIPT, [], DEFAULT_VRL).stdout
        cross_run = _run_cli(FIXED_SCRIPT, [], official_vrl)
        assert cross_run.returncode != 0
        assert "already has the scrubbing" in cross_run.stderr

    def test_invalid_field_name_rejected(self):
        res = _run_cli(FIXED_SCRIPT, ["--field", "bad;field"], DEFAULT_VRL)
        assert res.returncode != 0
        assert "only letters, digits" in res.stderr

    def test_sentry_project_json_string_relay_config_and_string_filters(self, tmp_path: Path):
        sentry_payload = {
            "slug": "checkout-api",
            "sensitiveFields": ["tax_id", "nationalId"],
            "safeFields": ["auth_provider"],
            "scrubIPAddresses": True,
            "relayPiiConfig": json.dumps({
                "rules": {
                    "internal_id": {"type": "pattern", "pattern": r"\bINT-[0-9]{5}\b"},
                    "multi": {"type": "multiple", "rules": ["@email", "internal_id"]},
                },
                "applications": {"$string": ["multi"]},
            }),
            "options": {
                "filters:error_messages": "ResizeObserver loop*\n\nScript error.*\n"
            },
        }
        proj_file = tmp_path / "sentry-project.json"
        proj_file.write_text(json.dumps(sentry_payload), encoding="utf-8")

        parsed = parse_sentry_project_json(proj_file)
        assert parsed["fields"] == ["tax_id", "nationalId"]
        assert parsed["safe_fields"] == ["auth_provider"]
        assert parsed["ip_addresses"] is True
        assert parsed["emails"] is True
        assert parsed["patterns"] == [r"\bINT-[0-9]{5}\b"]
        assert parsed["drops"] == ["ResizeObserver loop*", "Script error.*"]

        res = _run_cli(
            FIXED_SCRIPT,
            ["--sentry-project-json", str(proj_file), "--field", "extra_field"],
            DEFAULT_VRL,
        )
        assert res.returncode == 0, res.stderr
        out = res.stdout
        assert "tax_id" in out
        assert "national_id" in out
        assert "extra_field" in out
        assert '__bs_safe_keys = ["auth_provider"]' in out
        assert "del(.user.ip_address)" in out
        assert ("r'" + EMAIL_PATTERN + "'") in out
        assert r"r'\bINT-[0-9]{5}\b'" in out
        assert "ResizeObserver loop.*" in out
        assert "Script error\\..*" in out

    def test_sentry_project_json_dict_relay_config_and_list_filters(self):
        sentry_dict = {
            "sensitiveFields": ["ssn_last4"],
            "safeFields": [],
            "scrubIPAddresses": False,
            "relayPiiConfig": {
                "rules": {
                    "ip_rule": {"type": "ip"},
                    "custom_tok": {"type": "pattern", "pattern": r"\bMYTOK_[A-Z]{6}\b"},
                },
                "applications": {"$string": ["ip_rule", "custom_tok"]},
            },
            "options": {
                "filters:error_messages": ["NetworkError*", "AbortError*"]
            },
        }
        parsed = parse_sentry_project_json(sentry_dict)
        assert parsed["fields"] == ["ssn_last4"]
        assert parsed["ip_addresses"] is True
        assert parsed["emails"] is False
        assert parsed["patterns"] == [r"\bMYTOK_[A-Z]{6}\b"]
        assert parsed["drops"] == ["NetworkError*", "AbortError*"]


# ---------------------------------------------------------------------------
# 2. Unified Diff Verification
# ---------------------------------------------------------------------------

class TestUnifiedDiff:
    def test_diff_exists_and_matches_generator(self):
        assert DIFF_PATH.exists(), "python/scrub-errors.diff must exist"
        on_disk = DIFF_PATH.read_text(encoding="utf-8")
        assert on_disk.startswith("--- a/fixtures/official-scrub-errors.py\n")
        assert "+++ b/python/scrub_errors_fixed.py\n" in on_disk
        assert "@@" in on_disk
        regenerated = generate_unified_diff(
            official_path=OFFICIAL_SCRIPT,
            fixed_path=FIXED_SCRIPT,
            output_path=DIFF_PATH,
        )
        assert on_disk == regenerated


# ---------------------------------------------------------------------------
# 3. Eval Suite Schema & 50-Case Fixed Pass Tests
# ---------------------------------------------------------------------------

class TestEvalCasesSuite:
    def test_eval_suite_has_50_valid_cases_across_all_8_categories(self):
        assert len(EVAL_CASES) == 50
        ids = [c["id"] for c in EVAL_CASES]
        assert len(set(ids)) == 50, "All eval case IDs must be unique"
        categories = {c["category"] for c in EVAL_CASES}
        assert categories == REQUIRED_CATEGORIES

        required_keys = {
            "id", "category", "title", "description", "event", "options",
            "must_not_contain", "must_contain", "expect_dropped", "expect_pattern_stable",
        }
        option_keys = {"fields", "safe_fields", "patterns", "ip_addresses", "emails", "drops"}
        for case in EVAL_CASES:
            assert required_keys.issubset(case.keys()), f"Missing keys in {case.get('id')}"
            assert set(case["options"].keys()) == option_keys, f"Invalid options keys in {case['id']}"

    @pytest.mark.parametrize("case", EVAL_CASES, ids=[c["id"] for c in EVAL_CASES])
    def test_fixed_passes_eval_case(self, case):
        original_snapshot = copy.deepcopy(case["event"])
        result = evaluate_case(case)
        assert case["event"] == original_snapshot, "Simulator must not mutate input event"
        assert result["fixed_leaks"] == [], f"{case['id']} leaked: {result['fixed_leaks']}"
        assert result["fixed_false_positives"] == [], (
            f"{case['id']} false positives: {result['fixed_false_positives']}"
        )
        assert result["fixed_pass"] is True, f"{case['id']} failed on fixed simulator"
        if case["expect_pattern_stable"] and not case["expect_dropped"]:
            assert result["pattern_after"] == result["pattern_before"]
            assert len(result["pattern_after"]) == 24
            assert re.fullmatch(r"[0-9a-f]{24}", result["pattern_after"])

    def test_official_exposes_documented_bug_categories(self):
        results = [evaluate_case(c) for c in EVAL_CASES]
        by_cat: dict[str, list[dict]] = {}
        for r in results:
            by_cat.setdefault(r["category"], []).append(r)

        # Official MUST fail multiple cases in EVERY category!
        for cat in REQUIRED_CATEGORIES:
            fails = [r for r in by_cat[cat] if not r["official_pass"]]
            assert len(fails) >= 1, f"Expected official to fail at least 1 case in {cat}"

        # Specific bug classes called out in the spec
        by_id = {r["id"]: r for r in results}
        # Modern cloud/SaaS secrets leaked by official
        for cid in ("SL-01", "SL-02", "SL-03", "SL-04", "SL-05"):
            assert not by_id[cid]["official_pass"]
            assert len(by_id[cid]["official_leaks"]) >= 2
        # Unbounded substring false positives in official
        for cid in ("FP-01", "FP-02", "FP-04", "FP-07"):
            assert not by_id[cid]["official_pass"]
            assert len(by_id[cid]["official_false_positives"]) >= 4
        # Deep nesting (>6 levels) leaks in official
        for cid in ("DN-01", "DN-02", "DN-03", "DN-05", "DN-06"):
            assert not by_id[cid]["official_pass"]
            assert len(by_id[cid]["official_leaks"]) >= 1
        # session_id cookies & boolean leaves missed by official
        assert not by_id["CU-01"]["official_pass"]
        assert not by_id["CU-05"]["official_pass"]
        assert not by_id["SL-09"]["official_pass"]
        assert not by_id["SV-04"]["official_pass"]
        # Official false positives actively break Better Stack grouping ._pattern
        for cid in ("GS-02", "GS-03", "GS-05"):
            case = next(c for c in EVAL_CASES if c["id"] == cid)
            off_out = run_official_scrub_errors(case["event"], case["options"])
            assert off_out is not None
            assert off_out["_pattern"] != by_id[cid]["pattern_before"]


# ---------------------------------------------------------------------------
# 4. Grouping ._pattern Determinism & Canonical Hashing Tests
# ---------------------------------------------------------------------------

class TestGroupingPatternAndSimulator:
    def test_message_normalization_groups_similar_events(self):
        ev1 = {
            "summary": {
                "type": None,
                "message": "User 78901 (alice@acme.io) from 10.0.0.1 failed request 550e8400-e29b-41d4-a716-446655440000 ref deadbeef01",
            }
        }
        ev2 = {
            "summary": {
                "type": None,
                "message": "User 15678 (bob@other.org) from 192.168.4.5 failed request 123e4567-e89b-12d3-a456-426614174000 ref cafebabe99",
            }
        }
        p1 = run_default_betterstack(ev1)["_pattern"]
        p2 = run_default_betterstack(ev2)["_pattern"]
        assert p1 == p2
        assert len(p1) == 24

    def test_exception_uses_call_stack_hash_over_message(self):
        ev1 = {"summary": {"type": "KeyError", "call_stack_hash": "abc123", "message": "missing 'foo'"}}
        ev2 = {"summary": {"type": "KeyError", "call_stack_hash": "abc123", "message": "missing 'bar'"}}
        assert compute_betterstack_pattern(ev1) == compute_betterstack_pattern(ev2)

    def test_custom_fingerprint_with_default_placeholder(self):
        ev = {
            "summary": {"type": "TimeoutError", "call_stack_hash": "h123", "message": "timed out"},
            "fingerprint": ["svc-a", "{{ default }}", "v2"],
        }
        import hashlib
        expected = hashlib.sha256(b"svc-a:h123:TimeoutError:v2").hexdigest()[:24]
        assert compute_betterstack_pattern(ev) == expected

    def test_python_bool_not_exempted_as_int_under_token_key(self):
        ev = {"summary": {"type": "E", "message": "m"}, "extra": {"token": True, "count_token": 42, "float_token": 3.5}}
        out = run_fixed_scrub_vrl(ev)
        assert out is not None
        assert out["extra"]["token"] == "[Filtered]"
        assert out["extra"]["count_token"] == 42
        assert out["extra"]["float_token"] == 3.5


# ---------------------------------------------------------------------------
# 5. Parity Manifest Consistency Tests
# ---------------------------------------------------------------------------

class TestParityManifest:
    def test_manifest_matches_live_simulator_bit_for_bit(self):
        assert MANIFEST_PATH.exists(), "shared/parity-manifest.json must exist"
        manifest = hydrate_synthetic(json.loads(MANIFEST_PATH.read_text(encoding="utf-8")))
        assert manifest["total_cases"] == 50
        assert manifest["fixed_pass_count"] == 50
        assert len(manifest["cases"]) == 50

        required_entry_keys = {
            "id", "category", "title", "official_pass", "fixed_pass",
            "fixed_sha256", "official_sha256", "pattern_before", "pattern_after",
            "fixed_leaks", "official_leaks", "official_false_positives",
            "fixed_false_positives",
        }
        for case, entry in zip(EVAL_CASES, manifest["cases"]):
            assert required_entry_keys.issubset(entry.keys())
            live = evaluate_case(case)
            assert entry == live, f"Manifest mismatch on {case['id']}"
            assert entry["fixed_pass"] is True
            assert len(entry["fixed_sha256"]) == 64
            assert len(entry["official_sha256"]) == 64
