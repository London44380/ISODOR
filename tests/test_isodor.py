import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import isodor as m  # noqa: E402


def obs(status=200, size=100, h="a", error=None):
    return m.Observation(status, size, h, error)


class ComparatorTests(unittest.TestCase):
    def test_identical_hash_is_suspect(self):
        self.assertEqual(m.compare(obs(), obs()).level, m.SUSPECT)

    def test_same_status_close_size_is_suspect(self):
        self.assertEqual(m.compare(obs(size=1000, h="a"), obs(size=1010, h="b")).level, m.SUSPECT)

    def test_same_status_far_size_needs_review(self):
        self.assertEqual(m.compare(obs(size=1000, h="a"), obs(size=300, h="b")).level, m.REVIEW)

    def test_denied_variant_is_ok(self):
        for st in (401, 403, 302, 404):
            self.assertEqual(m.compare(obs(), obs(st, 10, "z")).level, m.OK)

    def test_variant_server_error_is_inconclusive_not_ok(self):
        # Regression: a 5xx is a server error, not an access-control
        # decision - must not be mistaken for a real denial (false negative
        # risk if a real IDOR response happens to coincide with a 503).
        for st in (500, 502, 503, 504):
            self.assertEqual(m.compare(obs(), obs(st, 10, "z")).level, m.INCONCLUSIVE)

    def test_failing_baseline_inconclusive(self):
        self.assertEqual(m.compare(obs(500), obs()).level, m.INCONCLUSIVE)
        self.assertEqual(m.compare(obs(403), obs(403)).level, m.INCONCLUSIVE)

    def test_network_error_inconclusive(self):
        self.assertEqual(m.compare(obs(), obs(0, 0, "", "Timeout")).level, m.INCONCLUSIVE)

    def test_different_success_codes_review(self):
        self.assertEqual(m.compare(obs(200, 100, "a"), obs(204, 0, "b")).level, m.REVIEW)

    def test_anonymous_open(self):
        self.assertEqual(m.classify_anonymous(obs(200)).level, m.OPEN)

    def test_anonymous_denied(self):
        for st in (401, 403, 302, 404):
            self.assertEqual(m.classify_anonymous(obs(st)).level, m.OK)

    def test_anonymous_server_error_is_inconclusive_not_ok(self):
        for st in (500, 502, 503, 504):
            self.assertEqual(m.classify_anonymous(obs(st)).level, m.INCONCLUSIVE)

    def test_anonymous_network_error(self):
        self.assertEqual(m.classify_anonymous(obs(0, 0, "", "Timeout")).level, m.INCONCLUSIVE)

    def test_sizes_similar(self):
        self.assertTrue(m.sizes_similar(0, 0, 0.02))
        self.assertFalse(m.sizes_similar(0, 10, 0.02))
        self.assertTrue(m.sizes_similar(100, 102, 0.02))
        self.assertFalse(m.sizes_similar(100, 110, 0.02))


class RateLimiterTests(unittest.TestCase):
    def test_spacing(self):
        t = [0.0]
        slept = []

        def sleep(s):
            slept.append(s)
            t[0] += s

        rl = m.RateLimiter(2.0, clock=lambda: t[0], sleep=sleep)
        rl.wait()
        rl.wait()
        rl.wait()
        self.assertEqual(len(slept), 2)
        self.assertAlmostEqual(sum(slept), 1.0)


class LootPathTests(unittest.TestCase):
    def test_relpath_is_sane(self):
        rel = m.relpath_for("GET", "https://app.example.com/api/users/1")
        self.assertEqual(rel, Path("app.example.com", "get", "api", "users", "1"))

    def test_relpath_root_is_index(self):
        rel = m.relpath_for("GET", "https://app.example.com/")
        self.assertEqual(rel, Path("app.example.com", "get", "index"))

    def test_relpath_traversal_segments_are_neutralized(self):
        rel = m.relpath_for("GET", "https://app.example.com/../../etc/passwd")
        self.assertNotIn("..", rel.parts)

    def test_relpath_query_adds_distinguishing_suffix(self):
        a = m.relpath_for("GET", "https://x.test/search?q=1")
        b = m.relpath_for("GET", "https://x.test/search?q=2")
        self.assertNotEqual(a, b)

    def test_safe_dest_accepts_normal_path(self):
        loot = Path("/tmp/loot-test-base")
        dest = m.safe_dest(loot, Path("host", "get", "file"))
        self.assertIsNotNone(dest)
        self.assertTrue(str(dest).startswith(str(loot.resolve())))

    def test_safe_dest_refuses_escape(self):
        loot = Path("/tmp/loot-test-base")
        # Even a maliciously crafted relative Path (bypassing relpath_for's
        # own sanitizing) must still be rejected here, belt-and-suspenders.
        dest = m.safe_dest(loot, Path("..", "..", "etc", "passwd"))
        self.assertIsNone(dest)

    def test_safe_dest_refuses_absolute_escape(self):
        loot = Path("/tmp/loot-test-base")
        dest = m.safe_dest(loot, Path("/etc/passwd"))
        self.assertIsNone(dest)


class SelectRowsTests(unittest.TestCase):
    def _row(self, level):
        ep = m.Endpoint("GET", "https://x.test/a")
        return m.Row(ep, obs(), obs(), m.Verdict(level, "r"))

    def test_nothing_downloaded_without_explicit_pick(self):
        rows = [self._row(m.SUSPECT), self._row(m.OK)]
        picked = m.select_rows(rows, read_input=lambda _: "q")
        self.assertEqual(picked, [])

    def test_select_all_then_finish(self):
        rows = [self._row(m.SUSPECT), self._row(m.REVIEW), self._row(m.OK)]
        answers = iter(["a", "s"])
        picked = m.select_rows(rows, read_input=lambda _: next(answers))
        self.assertEqual(len(picked), 2)  # OK is never a candidate

    def test_only_suspect_review_are_candidates(self):
        rows = [self._row(m.OK), self._row(m.INCONCLUSIVE)]
        picked = m.select_rows(rows, read_input=lambda _: "q")
        self.assertEqual(picked, [])


class ChooseTests(unittest.TestCase):
    def test_single_item_auto_picked_no_prompt(self):
        calls = []
        result = m.choose(["only.x.test"], "subdomain", read_input=lambda p: calls.append(p) or "1")
        self.assertEqual(result, "only.x.test")
        self.assertEqual(calls, [])  # never prompted

    def test_picks_by_number(self):
        result = m.choose(["a.x.test", "b.x.test", "c.x.test"], "subdomain", read_input=lambda _: "2")
        self.assertEqual(result, "b.x.test")

    def test_invalid_entries_are_reprompted(self):
        answers = iter(["0", "9", "x", "2"])
        result = m.choose(["a.x.test", "b.x.test"], "subdomain", read_input=lambda _: next(answers))
        self.assertEqual(result, "b.x.test")


class AutoSelectRowsTests(unittest.TestCase):
    def _row(self, level):
        ep = m.Endpoint("GET", "https://x.test/a")
        return m.Row(ep, obs(), obs(), m.Verdict(level, "r"))

    def test_grabs_every_candidate_without_prompting(self):
        rows = [self._row(m.OPEN), self._row(m.SUSPECT), self._row(m.REVIEW), self._row(m.OK)]
        picked = m.auto_select_rows(rows)
        self.assertEqual(len(picked), 3)  # OK is never a candidate

    def test_empty_when_no_candidates(self):
        rows = [self._row(m.OK), self._row(m.INCONCLUSIVE)]
        self.assertEqual(m.auto_select_rows(rows), [])


class DecidePivotTargetTests(unittest.TestCase):
    def test_no_subdomains_found_keeps_target_without_prompting(self):
        def boom(*a, **k):
            raise AssertionError("choose() must not be called with no candidates")
        self.assertIsNone(m.decide_pivot_target("x.test", [], auto=False, choose_fn=boom))

    def test_no_subdomains_found_explains_why_no_prompt(self):
        # Regression: used to return None silently, indistinguishable from a bug.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            m.decide_pivot_target("x.test", [], auto=False)
        self.assertIn("No subdomain found", buf.getvalue())

    def test_no_subdomains_found_with_auto_stays_silent(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            m.decide_pivot_target("x.test", [], auto=True)
        self.assertEqual(buf.getvalue(), "")

    def test_auto_keeps_original_without_prompting(self):
        def boom(*a, **k):
            raise AssertionError("choose() must not be called in --auto mode")
        subdomains = [{"host": "api.x.test"}]
        self.assertIsNone(m.decide_pivot_target("x.test", subdomains, auto=True, choose_fn=boom))

    def test_interactive_opens_menu_even_with_a_single_candidate(self):
        subdomains = [{"host": "api.x.test"}]
        seen = {}

        def fake_choose(items, label):
            seen["items"] = items
            return items[0]

        chosen = m.decide_pivot_target("x.test", subdomains, auto=False, choose_fn=fake_choose)
        self.assertEqual(chosen, "api.x.test")
        self.assertIn("api.x.test", seen["items"])
        self.assertIn("keep original target (x.test)", seen["items"])

    def test_keeping_original_returns_none(self):
        subdomains = [{"host": "api.x.test"}]
        chosen = m.decide_pivot_target("x.test", subdomains, auto=False,
                                       choose_fn=lambda items, label: "keep original target (x.test)")
        self.assertIsNone(chosen)

    def test_wildcard_skips_prompt_without_calling_choose(self):
        def boom(*a, **k):
            raise AssertionError("choose() must not be called under wildcard DNS")
        subdomains = [{"host": "anything.x.test"}, {"host": "other.x.test"}]
        chosen = m.decide_pivot_target("x.test", subdomains, auto=False, wildcard=True, choose_fn=boom)
        self.assertIsNone(chosen)


class AutoArgsTests(unittest.TestCase):
    def test_auto_flag_parsed(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--download", "--auto"]
        cfg = m.parse_args(argv)
        self.assertTrue(cfg.auto)

    def test_auto_defaults_to_false(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--download"]
        cfg = m.parse_args(argv)
        self.assertFalse(cfg.auto)

    def test_auto_also_accepted_with_subdomains_plus_paths(self):
        argv = ["--target", "https://x.test", "--i-am-authorized",
                "--subdomains", "--paths", "--auto"]
        cfg = m.parse_args(argv)
        self.assertTrue(cfg.auto)


class TargetAndWordlistTests(unittest.TestCase):
    def test_bare_host_gets_default_scheme(self):
        self.assertEqual(m.validate_target("app.example.com"), "https://app.example.com")

    def test_bare_ip_gets_default_scheme(self):
        self.assertEqual(m.validate_target("203.0.113.5"), "https://203.0.113.5")

    def test_explicit_scheme_argument(self):
        self.assertEqual(m.validate_target("app.example.com", scheme="http"), "http://app.example.com")

    def test_full_url_is_kept_as_is(self):
        self.assertEqual(m.validate_target("https://app.example.com/"), "https://app.example.com")

    def test_rejects_other_schemes(self):
        with self.assertRaises(m.ConfigError):
            m.validate_target("ftp://app.example.com")

    def test_ip_literal(self):
        self.assertTrue(m.ip_literal("203.0.113.5"))
        self.assertTrue(m.ip_literal("::1"))
        self.assertFalse(m.ip_literal("app.example.com"))

    def test_load_wordlist_default_when_no_path(self):
        self.assertEqual(m.load_wordlist(None, ["a", "b"]), ["a", "b"])

    def test_load_wordlist_from_file_skips_blank_and_comments(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            f = Path(tmp_dir) / "wl.txt"
            f.write_text("admin\n\n# comment\n/api/\n")
            words = m.load_wordlist(f, [])
        self.assertEqual(words, ["admin", "api/"])

    def test_load_wordlist_missing_file_raises(self):
        with self.assertRaises(m.ConfigError):
            m.load_wordlist(Path("/nonexistent/wordlist.txt"), [])

    def test_load_wordlist_empty_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            f = Path(tmp_dir) / "empty.txt"
            f.write_text("\n# only comments\n")
            with self.assertRaises(m.ConfigError):
                m.load_wordlist(f, [])


class SubdomainEnumTests(unittest.TestCase):
    def test_resolves_only_known_names(self):
        table = {"api.x.test": ["10.0.0.1"], "www.x.test": ["10.0.0.2"]}

        def fake_resolver(host, timeout):
            return table.get(host, [])

        found, wildcard = m.enumerate_subdomains(
            "x.test", ["api", "www", "doesnotexist"], probe=False, resolver=fake_resolver)
        self.assertFalse(wildcard)
        self.assertEqual({e["host"] for e in found}, {"api.x.test", "www.x.test"})

    def test_wildcard_dns_detected(self):
        def fake_resolver(host, timeout):
            return ["10.0.0.1"]  # literally everything resolves

        found, wildcard = m.enumerate_subdomains("x.test", ["anything"], probe=False, resolver=fake_resolver)
        self.assertTrue(wildcard)

    def test_resolve_returns_none_on_lookup_error(self):
        def failing_resolver(host, timeout):
            raise OSError("no such host")

        self.assertIsNone(m.resolve("nope.x.test", resolver=failing_resolver))

    def test_rate_limit_paces_every_candidate_even_unresolved_ones(self):
        """Regression: --rps must slow down EVERY DNS attempt, not just the
        ones that happen to resolve - most wordlist entries won't resolve,
        and skipping them used to let that majority run with no pacing."""
        calls = []
        rl_init = m.RateLimiter.wait

        def spy_wait(self):
            calls.append(1)

        def fake_resolver(host, timeout):
            return ["10.0.0.1"] if host.startswith("www.") else []  # only "www" resolves

        m.RateLimiter.wait = spy_wait
        try:
            m.enumerate_subdomains("x.test", ["www", "api", "doesnotexist1", "doesnotexist2"],
                                   probe=False, resolver=fake_resolver)
        finally:
            m.RateLimiter.wait = rl_init
        self.assertEqual(len(calls), 4)  # one wait() per word, resolved or not

    def test_rate_limit_also_paces_unresolved_candidates_while_probing(self):
        """Same regression, but with probe=True (the default for --subdomains),
        where the bug actually lived: the HTTP client's own limiter only ever
        fired for names that resolved, so unresolved ones (the majority) were
        never paced at all."""
        calls = []
        rl_init = m.RateLimiter.wait

        def spy_wait(self):
            calls.append(1)

        def fake_resolver(host, timeout):
            return []  # nothing resolves

        fake_client = _FakeHttpClient({})
        m.RateLimiter.wait = spy_wait
        try:
            m.enumerate_subdomains("x.test", ["a", "b", "c"], probe=True,
                                   resolver=fake_resolver, http_client=fake_client)
        finally:
            m.RateLimiter.wait = rl_init
        self.assertEqual(len(calls), 3)

    def test_ctrl_c_stops_early_and_keeps_partial_results(self):
        """Regression: Ctrl+C used to kill the whole process (see
        KeyboardInterrupt handling in __main__); on a long wordlist there was
        no way to stop just this scan and move on with what was found so
        far (e.g. to the automatic pivot picker)."""
        table = {"api.x.test": ["10.0.0.1"]}

        def resolver(host, timeout):
            if host == "boom.x.test":
                raise KeyboardInterrupt
            return table.get(host, [])

        found, wildcard = m.enumerate_subdomains(
            "x.test", ["api", "boom", "never-reached"], probe=False, resolver=resolver)
        self.assertFalse(wildcard)
        self.assertEqual({e["host"] for e in found}, {"api.x.test"})


class _FakeHttpClient:
    """Minimal stand-in for HttpClient.request, for brute_force_paths tests."""

    def __init__(self, responses: dict, default=None):
        self.responses = responses
        self.default = default or m.Observation(404, 9, "deadbeef")

    def request(self, method, url, headers, body=None):
        return self.responses.get(url, self.default)


class PathBruteForceTests(unittest.TestCase):
    def test_plain_404_is_filtered_out(self):
        client = _FakeHttpClient({})
        found, soft404 = m.brute_force_paths(client, "https://x.test", ["admin"])
        self.assertFalse(soft404)
        self.assertEqual(found, [])

    def test_real_hit_is_reported(self):
        client = _FakeHttpClient({"https://x.test/admin": m.Observation(200, 500, "cafe")})
        found, soft404 = m.brute_force_paths(client, "https://x.test", ["admin"])
        self.assertFalse(soft404)
        self.assertEqual(found, [{"path": "/admin", "status": 200, "size": 500}])

    def test_soft_404_hits_are_filtered(self):
        # Every unknown path (including the probe) answers identically with 200.
        client = _FakeHttpClient({}, default=m.Observation(200, 42, "sameevery"))
        found, soft404 = m.brute_force_paths(client, "https://x.test", ["admin", "backup"])
        self.assertTrue(soft404)
        self.assertEqual(found, [])

    def test_server_errors_are_not_reported_as_hits(self):
        # Regression: a target throttling/erroring mid-brute-force must not
        # flood the report with one meaningless "hit" per remaining word.
        client = _FakeHttpClient({"https://x.test/admin": m.Observation(503, 20, "throttled")})
        found, soft404 = m.brute_force_paths(client, "https://x.test", ["admin"])
        self.assertFalse(soft404)
        self.assertEqual(found, [])

    def test_soft_404_does_not_hide_a_genuinely_different_hit(self):
        def request(method, url, headers, body=None):
            if url.endswith("/admin"):
                return m.Observation(200, 9999, "different")
            return m.Observation(200, 42, "sameevery")
        client = _FakeHttpClient({})
        client.request = request
        found, soft404 = m.brute_force_paths(client, "https://x.test", ["admin", "backup"])
        self.assertTrue(soft404)
        self.assertEqual(found, [{"path": "/admin", "status": 200, "size": 9999}])

    def test_ctrl_c_stops_early_and_keeps_partial_results(self):
        """Same Ctrl+C early-stop as enumerate_subdomains, so a long path
        wordlist can also be interrupted without losing what was already
        found or killing the rest of the run."""
        def request(method, url, headers, body=None):
            if url.endswith("/admin"):
                return m.Observation(200, 500, "cafe")
            if url.endswith("/boom"):
                raise KeyboardInterrupt
            return m.Observation(404, 9, "deadbeef")
        client = _FakeHttpClient({})
        client.request = request
        found, soft404 = m.brute_force_paths(client, "https://x.test", ["admin", "boom", "never-reached"])
        self.assertFalse(soft404)
        self.assertEqual(found, [{"path": "/admin", "status": 200, "size": 500}])


class RenderReportModesTests(unittest.TestCase):
    def test_sections_omitted_when_mode_not_run(self):
        text = m.render_report("https://x.test")
        self.assertNotIn("Subdomains found", text)
        self.assertNotIn("Interesting paths", text)
        self.assertNotIn("Authorization diff", text)

    def test_section_present_but_empty_when_mode_ran_with_no_hits(self):
        text = m.render_report("https://x.test", subdomains=[], paths=[])
        self.assertIn("Subdomains found (0)", text)
        self.assertIn("Interesting paths (0)", text)
        self.assertIn("_None found._", text)

    def test_diff_rows_render(self):
        ep = m.Endpoint("GET", "https://x.test/a")
        row = m.Row(ep, obs(), obs(), m.Verdict(m.SUSPECT, "r"))
        text = m.render_report("https://x.test", rows=[row], variant_label="unauthenticated")
        self.assertIn("Authorization diff", text)
        self.assertIn("Suspect endpoints (1)", text)

    def test_pivot_note_shown_when_pivoted(self):
        text = m.render_report("https://x.test", pivoted_to="api.x.test")
        self.assertIn("api.x.test", text)
        self.assertIn("Pivoted", text)

    def test_no_pivot_note_when_not_pivoted(self):
        text = m.render_report("https://x.test")
        self.assertNotIn("Pivoted", text)

    def test_anon_only_render_uses_open_section_and_no_comparison_line(self):
        ep = m.Endpoint("GET", "https://x.test/a")
        row = m.Row(ep, obs(200), obs(200), m.Verdict(m.OPEN, "accessible with no authentication at all"))
        text = m.render_report("https://x.test", rows=[row], anon_only=True)
        self.assertIn("no authentication required", text)
        self.assertNotIn("baseline (authenticated) vs", text)
        self.assertIn("Open - no authentication needed (1)", text)


class AnonOnlyModeTests(unittest.TestCase):
    """--diff with no --auth-* at all: a mode the user explicitly asked for."""

    def test_no_credentials_does_not_raise(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null"]
        # Should fail later on "No endpoints found" in run(), never on missing credentials.
        cfg = m.parse_args(argv)
        self.assertTrue(cfg.anon_only)
        self.assertEqual(cfg.baseline_headers, {})

    def test_credentials_given_is_not_anon_only(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--auth-cookie", "s=1"]
        cfg = m.parse_args(argv)
        self.assertFalse(cfg.anon_only)


class _Headers:
    """Minimal stand-in for an HTTPMessage, just enough for get_all()."""

    def __init__(self, set_cookie_values):
        self._values = set_cookie_values

    def get_all(self, name):
        return self._values if name == "Set-Cookie" else None


class CookiesFromSetCookieTests(unittest.TestCase):
    def test_single_cookie(self):
        headers = _Headers(["session=abc123; Path=/; HttpOnly"])
        self.assertEqual(m._cookies_from_set_cookie(headers), {"session": "abc123"})

    def test_multiple_cookies(self):
        headers = _Headers(["session=abc123; Path=/", "csrftoken=xyz; Secure"])
        self.assertEqual(m._cookies_from_set_cookie(headers), {"session": "abc123", "csrftoken": "xyz"})

    def test_no_set_cookie_header(self):
        self.assertEqual(m._cookies_from_set_cookie(_Headers(None)), {})


class ExtractInputValueTests(unittest.TestCase):
    def test_name_then_value(self):
        html = '<input type="hidden" name="csrf_token" value="TOK123">'
        self.assertEqual(m._extract_input_value(html, "csrf_token"), "TOK123")

    def test_value_then_name(self):
        html = '<input value=\'TOK456\' type="hidden" name=\'csrf_token\'>'
        self.assertEqual(m._extract_input_value(html, "csrf_token"), "TOK456")

    def test_field_not_present(self):
        html = '<input type="hidden" name="other" value="x">'
        self.assertIsNone(m._extract_input_value(html, "csrf_token"))

    def test_field_present_without_value_attribute(self):
        html = '<input type="hidden" name="csrf_token">'
        self.assertIsNone(m._extract_input_value(html, "csrf_token"))


class _FakeLoginClient:
    def __init__(self, login=(200, {"session": "abc"}, None), fetch=(200, {}, "", None)):
        self._login, self._fetch = login, fetch
        self.login_calls: list = []
        self.fetch_calls: list = []

    def login(self, method, url, headers, body):
        self.login_calls.append((method, url, dict(headers), body))
        return self._login

    def fetch_text(self, url):
        self.fetch_calls.append(url)
        return self._fetch


class AutoLoginTests(unittest.TestCase):
    def test_simple_form_post_returns_cookie_header(self):
        client = _FakeLoginClient(login=(200, {"session": "abc123"}, None))
        headers = m.auto_login(client, "https://x.test/login", "POST",
                               "username", "alice", "password", "s3cret", {})
        self.assertEqual(headers, {"Cookie": "session=abc123"})
        method, url, hdrs, body = client.login_calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(hdrs["Content-Type"], "application/x-www-form-urlencoded")
        self.assertIn("username=alice", body)
        self.assertIn("password=s3cret", body)

    def test_json_body_used_when_requested(self):
        client = _FakeLoginClient(login=(200, {"session": "abc"}, None))
        m.auto_login(client, "https://x.test/login", "POST",
                    "username", "alice", "password", "s3cret", {}, use_json=True)
        method, url, hdrs, body = client.login_calls[0]
        self.assertEqual(hdrs["Content-Type"], "application/json")
        self.assertEqual(json.loads(body), {"username": "alice", "password": "s3cret"})

    def test_get_method_appends_query_string(self):
        client = _FakeLoginClient(login=(200, {"session": "abc"}, None))
        m.auto_login(client, "https://x.test/login", "GET",
                    "username", "alice", "password", "s3cret", {})
        method, url, hdrs, body = client.login_calls[0]
        self.assertEqual(method, "GET")
        self.assertIsNone(body)
        self.assertIn("username=alice", url)

    def test_extra_static_fields_included(self):
        client = _FakeLoginClient(login=(200, {"session": "abc"}, None))
        m.auto_login(client, "https://x.test/login", "POST",
                    "username", "alice", "password", "s3cret", {"remember": "1"})
        _, _, _, body = client.login_calls[0]
        self.assertIn("remember=1", body)

    def test_no_cookie_returned_raises(self):
        client = _FakeLoginClient(login=(401, {}, None))
        with self.assertRaises(m.ConfigError):
            m.auto_login(client, "https://x.test/login", "POST",
                        "username", "alice", "password", "wrong", {})

    def test_network_error_raises(self):
        client = _FakeLoginClient(login=(0, {}, "Timeout"))
        with self.assertRaises(m.ConfigError):
            m.auto_login(client, "https://x.test/login", "POST",
                        "username", "alice", "password", "s3cret", {})

    def test_cookie_on_rejected_status_still_raises(self):
        # Regression: some apps set a (e.g. fresh anonymous) cookie even on
        # a failed login - a 4xx/5xx must not be treated as a success just
        # because a Set-Cookie came back.
        client = _FakeLoginClient(login=(401, {"session": "anon-session"}, None))
        with self.assertRaises(m.ConfigError):
            m.auto_login(client, "https://x.test/login", "POST",
                        "username", "alice", "password", "wrong", {})

    def test_server_error_with_cookie_also_raises(self):
        client = _FakeLoginClient(login=(500, {"session": "whatever"}, None))
        with self.assertRaises(m.ConfigError):
            m.auto_login(client, "https://x.test/login", "POST",
                        "username", "alice", "password", "s3cret", {})

    def test_redirect_status_with_cookie_is_accepted(self):
        # A 3xx (redirect to the dashboard after login) is a normal success
        # path and must still be accepted.
        client = _FakeLoginClient(login=(302, {"session": "abc123"}, None))
        headers = m.auto_login(client, "https://x.test/login", "POST",
                               "username", "alice", "password", "s3cret", {})
        self.assertEqual(headers, {"Cookie": "session=abc123"})

    def test_csrf_field_fetched_and_merged(self):
        html = '<input type="hidden" name="csrf_token" value="TOK789">'
        client = _FakeLoginClient(login=(200, {"session": "abc"}, None),
                                  fetch=(200, {"pre": "cookie1"}, html, None))
        headers = m.auto_login(client, "https://x.test/login", "POST",
                               "username", "alice", "password", "s3cret", {},
                               csrf_field="csrf_token")
        self.assertEqual(client.fetch_calls, ["https://x.test/login"])
        _, _, hdrs, body = client.login_calls[0]
        self.assertIn("csrf_token=TOK789", body)
        self.assertEqual(hdrs["Cookie"], "pre=cookie1")
        self.assertIn("pre=cookie1", headers["Cookie"])
        self.assertIn("session=abc", headers["Cookie"])

    def test_csrf_field_missing_raises(self):
        client = _FakeLoginClient(fetch=(200, {}, "<html>no token here</html>", None))
        with self.assertRaises(m.ConfigError):
            m.auto_login(client, "https://x.test/login", "POST",
                        "username", "alice", "password", "s3cret", {},
                        csrf_field="csrf_token")

    def test_csrf_fetch_network_error_raises(self):
        client = _FakeLoginClient(fetch=(0, {}, "", "Timeout"))
        with self.assertRaises(m.ConfigError):
            m.auto_login(client, "https://x.test/login", "POST",
                        "username", "alice", "password", "s3cret", {},
                        csrf_field="csrf_token")


class LoginArgsTests(unittest.TestCase):
    def test_login_user_without_pass_raises(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--login-url", "/login", "--login-user", "alice"]
        with self.assertRaises(SystemExit):
            m.parse_args(argv)

    def test_login_user_without_url_raises(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--login-user", "alice", "--login-pass", "s3cret"]
        with self.assertRaises(SystemExit):
            m.parse_args(argv)

    def test_login_user_with_auth_cookie_raises(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--login-url", "/login",
                "--login-user", "alice", "--login-pass", "s3cret", "--auth-cookie", "s=1"]
        with self.assertRaises(SystemExit):
            m.parse_args(argv)

    def test_alt_login_user_without_pass_raises(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--login-url", "/login",
                "--login-user", "alice", "--login-pass", "s3cret", "--alt-login-user", "bob"]
        with self.assertRaises(SystemExit):
            m.parse_args(argv)

    def test_valid_login_args_parsed_and_resolved_against_target(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--login-url", "/login",
                "--login-user", "alice", "--login-pass", "s3cret"]
        cfg = m.parse_args(argv)
        self.assertEqual(cfg.login_url, "https://x.test/login")
        self.assertFalse(cfg.anon_only)  # a login is coming, not an anonymous run

    def test_absolute_login_url_kept_as_is(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--login-url", "https://auth.x.test/login",
                "--login-user", "alice", "--login-pass", "s3cret"]
        cfg = m.parse_args(argv)
        self.assertEqual(cfg.login_url, "https://auth.x.test/login")

    def test_login_field_parsed(self):
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--login-url", "/login",
                "--login-user", "alice", "--login-pass", "s3cret",
                "--login-field", "remember=1"]
        cfg = m.parse_args(argv)
        self.assertEqual(cfg.login_fields, {"remember": "1"})

    def test_login_json_with_get_method_still_parses(self):
        # --login-json has no effect with GET (just a warning), not an error.
        argv = ["--target", "https://x.test", "--i-am-authorized", "--diff",
                "--endpoints", "/dev/null", "--login-url", "/login",
                "--login-user", "alice", "--login-pass", "s3cret",
                "--login-method", "GET", "--login-json"]
        cfg = m.parse_args(argv)
        self.assertTrue(cfg.login_json)
        self.assertEqual(cfg.login_method, "GET")


if __name__ == "__main__":
    unittest.main()
