# SPDX-License-Identifier: Apache-2.0
"""The change guard: .github/guard/guard.sh on a small repository, and
.github/change_guard.py's verdict, its wait for the other checks and its
starting of a run again after a review.

The guard tests run the real script against a git repository made for the test,
with a rules file that uses every kind of rule.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD_SH = ROOT / ".github/guard/guard.sh"
SCRIPT = ROOT / ".github/change_guard.py"
BASH = shutil.which("bash")
GIT = shutil.which("git")
GO = shutil.which("go")


def _load():
    spec = importlib.util.spec_from_file_location("change_guard", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cg = _load()

HEAD = "a" * 40
OLD = "b" * 40
MAINTAINERS = {"maint"}


def review(login, state, commit=HEAD, association="MEMBER", at="2026-01-01T00:00:00Z"):
    return {
        "user": {"login": login},
        "state": state,
        "commit_id": commit,
        "author_association": association,
        "submitted_at": at,
    }


class ClassifyTests(unittest.TestCase):
    def test_a_clean_run_has_no_findings(self):
        self.assertEqual(cg.classify("changed paths: 1\nGUARD: PASS (0 items for review)\n"), ([], []))

    def test_fail_and_review_lines_are_read_and_detail_lines_are_not(self):
        out = (
            "FAIL    sealed path changed (M): vectors/a.json\n"
            "REVIEW  m: 1 exported identifiers added or changed:\n"
            "          . func New  func() int\n"
            "GUARD: FAIL (1 failures, 1 items for review)\n"
        )
        failures, reviews = cg.classify(out)
        self.assertEqual(failures, ["sealed path changed (M): vectors/a.json"])
        self.assertEqual(reviews, ["m: 1 exported identifiers added or changed:"])

    def test_output_with_no_closing_line_is_not_a_clean_run(self):
        with self.assertRaises(ValueError):
            cg.classify("changed paths: 0\n")

    def test_a_closing_line_that_disagrees_with_the_findings_is_refused(self):
        with self.assertRaises(ValueError):
            cg.classify("FAIL    x\nGUARD: PASS (0 items for review)\n")
        with self.assertRaises(ValueError):
            cg.classify("GUARD: FAIL (1 failures, 0 items for review)\n")


class JsonValuesTests(unittest.TestCase):
    def test_pages_written_one_after_another_are_read_as_one_list(self):
        one, two, three = {"n": 1}, {"n": 2}, {"n": 3}
        compact = json.dumps([one, two]) + json.dumps([three])
        lines = "".join(json.dumps(v) + "\n" for v in (one, two, three))
        pretty = json.dumps(one, indent=2) + "\n" + json.dumps([two, three], indent=2) + "\n"
        for text in (compact, lines, pretty):
            with self.subTest(text=text[:20]):
                self.assertEqual(cg.json_values(text), [one, two, three])

    def test_nothing_is_an_empty_list(self):
        self.assertEqual(cg.json_values(""), [])
        self.assertEqual(cg.json_values("[]\n"), [])

    def test_a_value_that_is_not_an_object_is_refused(self):
        for text in ('"message"', "[1, 2]", '{"n": 1} trailing'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    cg.json_values(text)


class MaintainersTests(unittest.TestCase):
    def test_handles_are_read_from_the_table_and_lower_cased(self):
        text = "| A | X | [@Some-One](https://github.com/Some-One) |\n| B | Y | [@other](https://github.com/other) |\n"
        self.assertEqual(cg.maintainers_of(text), {"some-one", "other"})

    def test_this_repository_lists_at_least_one_maintainer(self):
        self.assertTrue(cg.maintainers_of((ROOT / "MAINTAINERS.md").read_text(encoding="utf-8")))


class VerdictTests(unittest.TestCase):
    def verdict(self, failures=(), review_items=(), reviews=(), author="builder"):
        return cg.verdict(list(failures), list(review_items), list(reviews), author, HEAD, MAINTAINERS)[0]

    def test_nothing_found_may_merge(self):
        self.assertTrue(self.verdict())

    def test_review_items_need_an_approval(self):
        self.assertFalse(self.verdict(review_items=["x"]))
        self.assertTrue(self.verdict(review_items=["x"], reviews=[review("someone", "APPROVED")]))

    def test_an_approval_of_an_earlier_commit_does_not_count(self):
        self.assertFalse(self.verdict(review_items=["x"], reviews=[review("someone", "APPROVED", commit=OLD)]))

    def test_the_author_cannot_approve(self):
        self.assertFalse(self.verdict(review_items=["x"], reviews=[review("Builder", "APPROVED")]))

    def test_an_approver_is_a_member_a_collaborator_or_a_maintainer(self):
        for association in ("OWNER", "MEMBER", "COLLABORATOR"):
            with self.subTest(association=association):
                reviews = [review("someone", "APPROVED", association=association)]
                self.assertTrue(self.verdict(review_items=["x"], reviews=reviews))
        for association in ("CONTRIBUTOR", "NONE", "FIRST_TIME_CONTRIBUTOR", None):
            with self.subTest(association=association):
                reviews = [review("someone", "APPROVED", association=association)]
                self.assertFalse(self.verdict(review_items=["x"], reviews=reviews))

    def test_a_maintainer_counts_whatever_association_is_reported(self):
        for association in ("CONTRIBUTOR", "NONE", None):
            with self.subTest(association=association):
                reviews = [review("Maint", "APPROVED", association=association)]
                self.assertTrue(self.verdict(failures=["x"], reviews=reviews))
                self.assertTrue(self.verdict(review_items=["x"], reviews=reviews))
                blocked = [review("maint", "CHANGES_REQUESTED", association=association)]
                self.assertFalse(self.verdict(reviews=blocked))

    def test_a_failure_needs_a_maintainer(self):
        self.assertFalse(self.verdict(failures=["x"]))
        self.assertFalse(self.verdict(failures=["x"], reviews=[review("someone", "APPROVED")]))
        self.assertTrue(self.verdict(failures=["x"], reviews=[review("Maint", "APPROVED")]))

    def test_a_maintainer_who_is_the_author_cannot_clear_a_failure(self):
        self.assertFalse(self.verdict(failures=["x"], reviews=[review("maint", "APPROVED")], author="maint"))

    def test_a_comment_after_an_approval_leaves_it_standing(self):
        reviews = [
            review("maint", "APPROVED", at="2026-01-01T00:00:00Z"),
            review("maint", "COMMENTED", at="2026-01-02T00:00:00Z"),
        ]
        self.assertTrue(self.verdict(failures=["x"], reviews=reviews))

    def test_a_later_request_for_changes_or_a_dismissal_withdraws_an_approval(self):
        for state in ("CHANGES_REQUESTED", "DISMISSED"):
            with self.subTest(state=state):
                reviews = [
                    review("maint", "APPROVED", at="2026-01-01T00:00:00Z"),
                    review("maint", state, at="2026-01-02T00:00:00Z"),
                ]
                self.assertFalse(self.verdict(failures=["x"], reviews=reviews))

    def test_reviews_are_read_in_time_order_whatever_order_they_arrive_in(self):
        reviews = [
            review("maint", "CHANGES_REQUESTED", at="2026-01-02T00:00:00Z"),
            review("maint", "APPROVED", at="2026-01-01T00:00:00Z"),
        ]
        self.assertFalse(self.verdict(review_items=["x"], reviews=reviews))

    def test_an_excluded_login_does_not_approve_but_still_blocks(self):
        args = (["x"], [], [review("maint", "APPROVED")], "builder", HEAD, MAINTAINERS, {"maint"})
        self.assertFalse(cg.verdict(*args)[0])
        blocked = ([], [], [review("maint", "CHANGES_REQUESTED")], "builder", HEAD, MAINTAINERS, {"maint"})
        self.assertFalse(cg.verdict(*blocked)[0])

    def test_a_request_for_changes_blocks_even_a_clean_pull_request(self):
        self.assertFalse(self.verdict(reviews=[review("someone", "CHANGES_REQUESTED")]))
        reviews = [review("maint", "APPROVED"), review("someone", "CHANGES_REQUESTED")]
        self.assertFalse(self.verdict(review_items=["x"], reviews=reviews))

    def test_a_request_for_changes_from_someone_who_is_not_a_reviewer_does_not_block(self):
        self.assertTrue(self.verdict(reviews=[review("stranger", "CHANGES_REQUESTED", association="NONE")]))


GUARD_FILES = {".github/workflows/change-guard.yml", ".github/workflows/change-guard-review.yml"}


def run_(workflow, status="completed", conclusion="success", event="pull_request", at="2026-01-01T00:00:00Z", id_=1):
    """A workflow run as the API lists it. `workflow` is both its name and its file."""
    return {
        "id": id_,
        "name": workflow,
        "path": f".github/workflows/{workflow}.yml",
        "workflow_id": sum(map(ord, workflow)),
        "event": event,
        "head_sha": HEAD,
        "status": status,
        "conclusion": conclusion,
        "created_at": at,
    }


def check(name, app="github-actions", status="completed", conclusion="success", id_=1):
    return {"id": id_, "name": name, "app": {"id": sum(map(ord, app)), "slug": app}, "status": status, "conclusion": conclusion}


class ChecksStateTests(unittest.TestCase):
    def state(self, runs=(), checks=()):
        return cg.checks_state(list(runs), list(checks), GUARD_FILES)

    def test_the_guards_own_workflows_are_left_out(self):
        runs = [
            run_("change-guard", status="in_progress", conclusion=None),
            run_("change-guard-review", conclusion="failure", event="pull_request_review"),
            run_("go"),
        ]
        self.assertEqual(self.state(runs), ("green", ["go on pull_request"]))

    def test_a_workflow_file_named_with_a_ref_is_still_recognised(self):
        own = dict(run_("change-guard", conclusion="failure"), path=".github/workflows/change-guard.yml@refs/heads/main")
        self.assertEqual(self.state([own]), ("green", []))

    def test_skipped_and_neutral_count_as_passed(self):
        runs = [run_("a", conclusion="skipped"), run_("b", conclusion="neutral"), run_("c")]
        self.assertEqual(self.state(runs)[0], "green")

    def test_a_failed_or_cancelled_run_fails_even_while_others_run(self):
        for conclusion in ("failure", "cancelled", "timed_out", "action_required", "startup_failure"):
            with self.subTest(conclusion=conclusion):
                runs = [run_("a", conclusion=conclusion), run_("b", status="queued", conclusion=None)]
                self.assertEqual(self.state(runs), ("failed", [f"a on pull_request ({conclusion})"]))

    def test_an_unfinished_run_is_pending(self):
        runs = [run_("a"), run_("b", status="in_progress", conclusion=None)]
        self.assertEqual(self.state(runs), ("pending", ["b on pull_request"]))

    def test_only_the_newest_run_of_a_workflow_counts(self):
        replaced = run_("go", conclusion="cancelled", at="2026-01-01T00:00:00Z", id_=1)
        newer = run_("go", at="2026-01-01T00:05:00Z", id_=2)
        self.assertEqual(self.state([replaced, newer])[0], "green")
        self.assertEqual(self.state([newer, replaced])[0], "green")
        passed = run_("go", at="2026-01-01T00:00:00Z", id_=1)
        broke = run_("go", conclusion="failure", at="2026-01-01T00:05:00Z", id_=2)
        self.assertEqual(self.state([passed, broke])[0], "failed")
        running = run_("go", status="in_progress", conclusion=None, at="2026-01-01T00:05:00Z", id_=2)
        self.assertEqual(self.state([replaced, running])[0], "pending")

    def test_runs_created_in_the_same_second_are_ordered_by_id(self):
        first = run_("go", conclusion="cancelled", id_=1)
        second = run_("go", id_=2)
        self.assertEqual(self.state([second, first])[0], "green")

    def test_one_workflow_on_two_events_counts_twice(self):
        runs = [run_("go"), run_("go", conclusion="failure", event="push", at="2025-12-31T00:00:00Z")]
        self.assertEqual(self.state(runs), ("failed", ["go on push (failure)"]))

    def test_a_check_from_another_app_counts(self):
        self.assertEqual(self.state([run_("go")], [check("dco", app="dco", conclusion="failure")])[0], "failed")
        self.assertEqual(self.state([run_("go")], [check("dco", app="dco", status="queued", conclusion=None)])[0], "pending")
        self.assertEqual(self.state([run_("go")], [check("dco", app="dco")]), ("green", ["dco", "go on pull_request"]))

    def test_a_job_of_a_workflow_is_judged_by_its_run_and_not_twice(self):
        # The cancelled job belongs to a run that a newer run replaced.
        self.assertEqual(self.state([run_("go")], [check("test", conclusion="cancelled")])[0], "green")

    def test_only_the_newest_check_of_a_name_from_an_app_counts(self):
        checks = [check("dco", app="dco", conclusion="failure", id_=1), check("dco", app="dco", id_=2)]
        self.assertEqual(self.state(checks=checks)[0], "green")


class WaitTests(unittest.TestCase):
    def wait(self, polls, min_seconds=0, timeout_seconds=100):
        """Run the loop over a list of poll results; each poll advances the clock by ten seconds."""
        state = {"now": 0.0, "calls": 0}

        def fetch(repo, sha):
            index = min(state["calls"], len(polls) - 1)
            state["calls"] += 1
            return polls[index], []

        def sleep(seconds):
            state["now"] += seconds

        ok, reason = cg.wait_for_checks(
            "o/r", HEAD, GUARD_FILES, min_seconds, timeout_seconds, 10, fetch=fetch,
            clock=lambda: state["now"], sleep=sleep,
        )
        return ok, reason, state["calls"]

    OWN = run_("change-guard", status="in_progress", conclusion=None)
    GREEN = [OWN, run_("go")]
    PENDING = [OWN, run_("go", status="in_progress", conclusion=None)]
    FAILED = [OWN, run_("go", conclusion="failure")]

    def test_green_needs_two_polls_in_a_row(self):
        ok, _, calls = self.wait([self.GREEN])
        self.assertTrue(ok)
        self.assertEqual(calls, 2)

    def test_a_workflow_that_starts_late_resets_the_count(self):
        ok, _, calls = self.wait([self.GREEN, self.PENDING, self.GREEN])
        self.assertTrue(ok)
        self.assertEqual(calls, 4)

    def test_green_is_not_believed_before_the_minimum_wait(self):
        ok, _, calls = self.wait([self.GREEN], min_seconds=45)
        self.assertTrue(ok)
        self.assertEqual(calls, 6)  # polls at 0, 10, 20, 30, 40 and 50 seconds

    def test_a_commit_with_no_other_check_passes_after_the_minimum_wait(self):
        ok, reason, _ = self.wait([[self.OWN]], min_seconds=20)
        self.assertTrue(ok)
        self.assertIn("0 other workflow run(s) and check(s)", reason)

    def test_a_list_that_does_not_show_this_run_is_not_believed(self):
        for listing in ([], [run_("go")]):
            with self.subTest(listing=len(listing)):
                ok, reason, _ = self.wait([listing], timeout_seconds=30)
                self.assertFalse(ok)
                self.assertIn("own run", reason)

    def test_runs_of_another_commit_are_not_this_commits_checks(self):
        elsewhere = dict(run_("go", conclusion="failure"), head_sha=OLD)
        ok, _, _ = self.wait([[self.OWN, elsewhere]])
        self.assertTrue(ok)
        only_elsewhere = [dict(self.OWN, head_sha=OLD), dict(run_("go"), head_sha=OLD)]
        ok, reason, _ = self.wait([only_elsewhere], timeout_seconds=30)
        self.assertFalse(ok)
        self.assertIn("own run", reason)

    def test_a_failure_stops_the_wait_at_once(self):
        ok, reason, calls = self.wait([self.PENDING, self.FAILED])
        self.assertFalse(ok)
        self.assertEqual(calls, 2)
        self.assertIn("go on pull_request (failure)", reason)

    def test_a_run_that_never_finishes_times_out(self):
        ok, reason, _ = self.wait([self.PENDING], timeout_seconds=30)
        self.assertFalse(ok)
        self.assertIn("timed out", reason)
        self.assertIn("go on pull_request", reason)


class RerunTests(unittest.TestCase):
    RUNS = [
        {"databaseId": 11, "status": "completed", "createdAt": "2026-01-01T00:00:00Z"},
        {"databaseId": 22, "status": "completed", "createdAt": "2026-01-02T00:00:00Z"},
    ]

    def rerun(self, runs, statuses, cancel_fails=False, settle_seconds=30):
        """Run rerun_newest against a gh that answers `run view` with each status in turn."""
        calls = []
        remaining = list(statuses)
        now = {"t": 0.0}

        def gh(args):
            calls.append(" ".join(args[:3]))
            if args[:2] == ["run", "list"]:
                self.assertEqual(args[args.index("--commit") + 1], HEAD)
                self.assertEqual(args[args.index("--event") + 1], "pull_request")
                return json.dumps(runs)
            if args[:2] == ["run", "view"]:
                return json.dumps({"status": remaining.pop(0) if len(remaining) > 1 else remaining[0]})
            if args[:2] == ["run", "cancel"] and cancel_fails:
                raise subprocess.CalledProcessError(1, "gh")
            return ""

        def sleep(seconds):
            now["t"] += seconds

        result = cg.rerun_newest(
            "o/r", "change-guard.yml", HEAD, settle_seconds=settle_seconds, interval_seconds=10, gh=gh,
            clock=lambda: now["t"], sleep=sleep,
        )
        return result, calls

    def test_no_run_for_the_commit_is_nothing_to_do(self):
        result, calls = self.rerun([], ["completed"])
        self.assertIn("nothing to start again", result)
        self.assertEqual(calls, ["run list --repo"])

    def test_the_newest_finished_run_is_started_again(self):
        result, calls = self.rerun(self.RUNS, ["completed"])
        self.assertEqual(result, "started run 22 again")
        self.assertEqual(calls, ["run list --repo", "run view 22", "run rerun 22"])

    def test_a_run_that_has_not_finished_is_stopped_first(self):
        _, calls = self.rerun(self.RUNS, ["in_progress", "in_progress", "completed"])
        self.assertEqual(
            calls, ["run list --repo", "run view 22", "run cancel 22", "run view 22", "run view 22", "run rerun 22"]
        )

    def test_a_run_that_finished_while_being_stopped_is_still_started_again(self):
        _, calls = self.rerun(self.RUNS, ["queued", "completed"], cancel_fails=True)
        self.assertEqual(calls[-1], "run rerun 22")

    def test_a_run_that_does_not_stop_is_an_error_and_is_not_started_again(self):
        with self.assertRaises(RuntimeError):
            self.rerun(self.RUNS, ["in_progress"], settle_seconds=30)


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "MAINTAINERS.md").write_text("| M | X | [@maint](https://github.com/maint) |\n", encoding="utf-8")

    def verdict(self, guard_output, reviews=()):
        (self.tmp / "guard.out").write_text(guard_output, encoding="utf-8")
        (self.tmp / "reviews.jsonl").write_text("".join(json.dumps(r) + "\n" for r in reviews), encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(SCRIPT), "verdict", "--guard-output", str(self.tmp / "guard.out"),
             "--reviews", str(self.tmp / "reviews.jsonl"), "--author", "builder", "--head-sha", HEAD,
             "--maintainers", str(self.tmp / "MAINTAINERS.md")],
            capture_output=True, text=True,
        )

    def test_exit_status_follows_the_verdict(self):
        self.assertEqual(self.verdict("GUARD: PASS (0 items for review)\n").returncode, 0)
        flagged = "FAIL    x changed\nGUARD: FAIL (1 failures, 0 items for review)\n"
        p = self.verdict(flagged)
        self.assertEqual(p.returncode, 1)
        self.assertIn("May not merge yet", p.stdout)
        self.assertIn("- x changed", p.stdout)
        self.assertEqual(self.verdict(flagged, [review("maint", "APPROVED")]).returncode, 0)

    def test_an_unfinished_guard_run_cannot_be_decided(self):
        p = self.verdict("changed paths: 3\n")
        self.assertEqual(p.returncode, 2)
        self.assertIn("did not finish", p.stderr)

    def test_a_line_cut_inside_a_character_can_still_be_decided(self):
        (self.tmp / "guard.out").write_bytes(b"REVIEW  skip added: \xc3\nGUARD: PASS (1 items for review)\n")
        (self.tmp / "reviews.jsonl").write_text(json.dumps(review("someone", "APPROVED")), encoding="utf-8")
        p = subprocess.run(
            [sys.executable, str(SCRIPT), "verdict", "--guard-output", str(self.tmp / "guard.out"),
             "--reviews", str(self.tmp / "reviews.jsonl"), "--author", "builder", "--head-sha", HEAD,
             "--maintainers", str(self.tmp / "MAINTAINERS.md")],
            capture_output=True,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_a_maintainers_file_with_no_handle_cannot_be_decided(self):
        (self.tmp / "MAINTAINERS.md").write_text("nobody\n", encoding="utf-8")
        self.assertEqual(self.verdict("GUARD: PASS (0 items for review)\n").returncode, 2)

    @unittest.skipUnless(BASH, "needs bash")
    def test_wait_reads_the_runs_and_the_checks_through_gh(self):
        fake = self.tmp / "bin"
        fake.mkdir()
        gh = fake / "gh"
        for conclusion, expected in (("success", 0), ("failure", 1)):
            with self.subTest(conclusion=conclusion):
                run = json.dumps(run_("change-guard", status="in_progress", conclusion=None))
                run += "\n" + json.dumps(run_("go", conclusion=conclusion))
                job = json.dumps(check("test", conclusion=conclusion))
                gh.write_text(
                    f"#!{BASH}\ncase \"$*\" in\n"
                    f"  *actions/runs\\?head_sha={HEAD}*) printf '%s\\n' '{run}' ;;\n"
                    f"  *commits/{HEAD}/check-runs*) printf '%s\\n' '{job}' ;;\n"
                    "  *) exit 1 ;;\nesac\n",
                    encoding="utf-8",
                )
                gh.chmod(0o755)
                env = dict(os.environ, PATH=f"{fake}{os.pathsep}{os.environ['PATH']}")
                p = subprocess.run(
                    [sys.executable, str(SCRIPT), "wait", "--repo", "o/r", "--sha", HEAD,
                     "--self", ".github/workflows/change-guard.yml", "--min-seconds", "0", "--interval-seconds", "0"],
                    capture_output=True, text=True, env=env,
                )
                self.assertEqual(p.returncode, expected, p.stdout + p.stderr)

    @unittest.skipUnless(BASH, "needs bash")
    def test_rerun_starts_the_run_again_through_gh(self):
        fake = self.tmp / "bin"
        fake.mkdir()
        log = self.tmp / "gh.log"
        listing = json.dumps([{"databaseId": 7, "status": "completed", "createdAt": "2026-01-01T00:00:00Z"}])
        (fake / "gh").write_text(
            f"#!{BASH}\nprintf '%s\\n' \"$1 $2\" >> '{log}'\n"
            f"case \"$2\" in list) printf '%s' '{listing}' ;; view) printf '%s' '{{\"status\":\"completed\"}}' ;; esac\n",
            encoding="utf-8",
        )
        (fake / "gh").chmod(0o755)
        env = dict(os.environ, PATH=f"{fake}{os.pathsep}{os.environ['PATH']}")
        p = subprocess.run(
            [sys.executable, str(SCRIPT), "rerun", "--repo", "o/r", "--sha", HEAD, "--workflow", "change-guard.yml"],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("started run 7 again", p.stdout)
        self.assertEqual(log.read_text(encoding="utf-8").split("\n")[:3], ["run list", "run view", "run rerun"])

    @unittest.skipUnless(BASH, "needs bash")
    def test_rerun_says_what_to_do_when_gh_fails(self):
        fake = self.tmp / "bin"
        fake.mkdir()
        (fake / "gh").write_text(f"#!{BASH}\necho 'HTTP 403' >&2\nexit 1\n", encoding="utf-8")
        (fake / "gh").chmod(0o755)
        env = dict(os.environ, PATH=f"{fake}{os.pathsep}{os.environ['PATH']}")
        p = subprocess.run(
            [sys.executable, str(SCRIPT), "rerun", "--repo", "o/r", "--sha", HEAD, "--workflow", "change-guard.yml"],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(p.returncode, 2)
        self.assertIn("HTTP 403", p.stderr)
        self.assertIn("Run the change guard job again", p.stderr)

    @unittest.skipUnless(BASH, "needs bash")
    def test_wait_cannot_decide_when_gh_fails(self):
        fake = self.tmp / "bin"
        fake.mkdir()
        (fake / "gh").write_text(f"#!{BASH}\nexit 1\n", encoding="utf-8")
        (fake / "gh").chmod(0o755)
        env = dict(os.environ, PATH=f"{fake}{os.pathsep}{os.environ['PATH']}")
        p = subprocess.run(
            [sys.executable, str(SCRIPT), "wait", "--repo", "o/r", "--sha", HEAD,
             "--self", ".github/workflows/change-guard.yml"],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(p.returncode, 2)


class SealedPathsTests(unittest.TestCase):
    def test_the_rules_seal_the_schemas_and_pinned_vectors(self):
        sealed = [line.split()[1] for line in (ROOT / ".github/guard/rules").read_text().splitlines() if line.startswith("sealed ")]
        for path in (
            "go/store/schemas/record-header.schema.json", "capsulectl/schemas/check-plugin-vectors/a.json",
            "go/artifact/artifacttest/vectors.json", "adapters/buzz/tests/vectors/a.json",
            "adapters/buzz/fixtures/nip01-vectors/a.json", "go/store/adapter/acp/schema/schema.delegate_payment.json",
            "go/store/adapter/ucp/schema/v2026-08-25/a.json", ".gitattributes", "go/.gitattributes",
            "adapters/buzz/fixtures/events/a.json", "go.work", "go/go.work.sum", "go/vendor/modules.txt",
            "capsulectl/vendor/a/a.go",
        ):
            with self.subTest(path=path):
                self.assertTrue(any(re.search(pattern, path) for pattern in sealed))


class WorkflowTests(unittest.TestCase):
    """What a pull request against another branch may not do: bring the guard that judges it."""

    def read(self, name):
        return (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")

    def test_the_guard_comes_from_the_default_branch_and_any_other_base_fails(self):
        text = self.read("change-guard.yml")
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", text)
        self.assertNotIn("ref: ${{ github.event.pull_request.base.ref }}", text)
        self.assertIn('if [ "$BASE_REF" != "$DEFAULT_BRANCH" ]; then', text)
        self.assertIn("types: [opened, synchronize, reopened, edited, ready_for_review]", text)

    def test_the_rerun_takes_its_script_from_the_default_branch_only(self):
        text = self.read("change-guard-review.yml")
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", text)
        self.assertNotIn("ref: ${{ github.event.pull_request.base.ref }}", text)
        self.assertIn("github.event.pull_request.base.ref == github.event.repository.default_branch", text)


class AppliesStepTests(unittest.TestCase):
    """The workflow's first step, run as written, against a gh that lists the commit's pull requests."""

    def step(self, ref, pulls, author="someone", authors="bot"):
        lines = (ROOT / ".github/workflows/change-guard.yml").read_text(encoding="utf-8").split("\n")
        start = lines.index("      - name: Whether the guard applies")
        start = lines.index("        run: |", start) + 1
        script = []
        for line in lines[start:]:
            if line and not line.startswith("          "):
                break
            script.append(line[10:])
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "pulls.json").write_text(json.dumps(pulls), encoding="utf-8")
        (tmp / "gh").write_text(f"#!{BASH}\ncat '{tmp}/pulls.json'\n", encoding="utf-8")
        (tmp / "gh").chmod(0o755)
        env = dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}", GITHUB_OUTPUT=str(tmp / "out"),
                   GITHUB_REPOSITORY="o/r", HEAD_REF=ref, HEAD_SHA=HEAD, AUTHOR=author, AUTHORS=authors)
        p = subprocess.run([BASH, "-c", "\n".join(script)], env=env, capture_output=True, text=True)
        out = (tmp / "out").read_text() if (tmp / "out").exists() else ""
        return p.returncode, out.strip()

    def pull(self, ref, author="someone", state="open", sha=HEAD):
        return {"number": 7, "state": state, "head": {"ref": ref, "sha": sha}, "user": {"login": author}}

    @unittest.skipUnless(BASH and shutil.which("jq"), "needs bash and jq")
    def test_who_is_guarded_and_who_shares_a_commit_with_one(self):
        self.assertEqual(self.step("harden/x", []), (0, "guarded=true"))
        self.assertEqual(self.step("Harden/x", []), (0, "guarded=true"))
        self.assertEqual(self.step("x", [], author="Bot"), (0, "guarded=true"))
        self.assertEqual(self.step("x", [self.pull("x"), self.pull("harden/y", state="closed"),
                                         self.pull("harden/z", sha=OLD)]), (0, "guarded=false"))
        for other in (self.pull("harden/y"), self.pull("y", author="bot")):
            with self.subTest(other=other):
                self.assertEqual(self.step("x", [self.pull("x"), other]), (1, ""))


RULES = """\
module m
noexport m docs/PARITY.tsv
sealed ^vectors/
frozen (^|/)testdata/
allow-add (^|/)testdata/fuzz/
guarded ^ci/
"""

LIB = """\
package m

// Hello says hello.
func Hello() string { return "hi" }

// Options configures Hello.
type Options struct {
\tName string `json:"name"`
}
"""

LIB_TEST = """\
package m

import "testing"

func TestHello(t *testing.T) {
\tif Hello() != "hi" {
\t\tt.Fatal("unexpected")
\t}
}
"""


@unittest.skipUnless(BASH and GIT and GO, "needs bash, git and go")
class GuardScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "repo"
        self.rules = self.tmp / "rules"
        self.rules.write_text(RULES, encoding="utf-8")
        self.env = dict(
            os.environ, GOFLAGS="-mod=mod", GOTOOLCHAIN="local", GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_SYSTEM=os.devnull, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
        )
        files = {
            "m/go.mod": "module example.test/m\n\ngo 1.21\n\nrequire example.test/dep v1.2.0\n",
            "m/lib.go": LIB,
            "m/lib_test.go": LIB_TEST,
            "m/testdata/case.json": "{}\n",
            "vectors/a.json": "{}\n",
            "vectors/SHA256SUMS": "0  a.json\n",
            "docs/PARITY.tsv": "Hello\n",
            "ci/run.sh": "true\n",
        }
        for name, text in files.items():
            self.write(name, text)
        self.git("init", "-q", "-b", "main")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.run(
            [GIT, *args], cwd=self.repo, env=self.env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def append(self, name, text):
        self.write(name, (self.repo / name).read_text(encoding="utf-8") + text)

    def guard(self):
        p = subprocess.run(
            [BASH, str(GUARD_SH), str(self.repo), str(self.rules), self.base],
            env=self.env, capture_output=True, text=True,
        )
        failures, reviews = cg.classify(p.stdout)
        self.assertEqual(p.returncode, 1 if failures else 0, p.stdout + p.stderr)
        return failures, reviews

    def assert_fails_on(self, fragment):
        failures, _ = self.guard()
        self.assertTrue(any(fragment in f for f in failures), failures)

    def assert_clean(self):
        self.assertEqual(self.guard(), ([], []))

    def test_an_untouched_tree_is_clean(self):
        self.assert_clean()

    def test_an_ordinary_change_is_clean(self):
        self.append("m/lib.go", "\nfunc helper() int { return 1 }\n")
        self.append("m/lib_test.go", "\nfunc TestHelper(t *testing.T) {\n\tif helper() != 1 {\n\t\tt.Fatal()\n\t}\n}\n")
        self.assert_clean()

    def test_a_sealed_file_may_not_change_and_nothing_may_be_added_beside_it(self):
        self.append("vectors/a.json", " ")
        self.assert_fails_on("sealed path changed (M): vectors/a.json")
        self.git("checkout", "--", ".")
        self.write("vectors/b.json", "{}\n")
        self.assert_fails_on("sealed path changed (A): vectors/b.json")

    def test_a_frozen_file_may_not_change_but_a_new_one_may_be_added(self):
        self.write("m/testdata/new.json", "{}\n")
        self.assert_clean()
        self.append("m/testdata/case.json", " ")
        self.assert_fails_on("frozen file changed (M): m/testdata/case.json")

    def test_a_fuzz_corpus_may_be_added_under_test_data(self):
        self.write("m/testdata/fuzz/FuzzHello/seed", "go test fuzz v1\n")
        self.assert_clean()

    def test_a_guarded_path_is_listed_and_does_not_fail(self):
        self.append("ci/run.sh", "true\n")
        failures, reviews = self.guard()
        self.assertEqual(failures, [])
        self.assertEqual(reviews, ["guarded path changed (M): ci/run.sh"])

    def test_a_removed_or_changed_exported_identifier_fails(self):
        self.write("m/lib.go", LIB.replace("func Hello() string", "func Hello(n int) string"))
        self.assert_fails_on("exported identifiers removed or changed")
        self.write("m/lib.go", LIB.replace('`json:"name"`', '`json:"label"`'))
        self.assert_fails_on("exported identifiers removed or changed")
        self.write("m/lib.go", LIB.replace("func Hello()", "func hello()"))
        self.assert_fails_on("exported identifiers removed or changed")

    def test_a_new_exported_identifier_needs_its_parity_row(self):
        self.append("m/lib.go", "\n// New is new.\nfunc New() int { return 1 }\n")
        self.assert_fails_on("new exported identifiers without a row in docs/PARITY.tsv: New")
        self.append("docs/PARITY.tsv", "New\n")
        failures, reviews = self.guard()
        self.assertEqual(failures, [])
        self.assertTrue(any("new exported identifiers, with their rows in docs/PARITY.tsv" in r for r in reviews))

    def test_a_deleted_test_fails(self):
        (self.repo / "m/lib_test.go").unlink()
        failures, _ = self.guard()
        self.assertTrue(any("test file deleted or moved: m/lib_test.go" in f for f in failures), failures)
        self.assertTrue(any("fewer Test functions" in f for f in failures), failures)

    def test_a_lint_suppression_fails_and_a_skip_is_listed(self):
        self.append("m/lib_test.go", "\nfunc TestLater(t *testing.T) {\n\tt.Skip(\"later\")\n}\n")
        failures, reviews = self.guard()
        self.assertEqual(failures, [])
        self.assertTrue(any(r.startswith("skip added in m/lib_test.go") for r in reviews), reviews)
        self.append("m/lib.go", "\nvar _ = 1 //nolint:unused\n")
        self.assert_fails_on("lint suppression added in m/lib.go")

    def test_module_file_changes_fail(self):
        cases = {
            "direct requirements added or removed": "\nrequire example.test/other v1.0.0\n",
            "the toolchain lines changed": "\ntoolchain go1.21.5\n",
            "the replace lines changed": "\nreplace example.test/other => ../other\n",
        }
        for fragment, addition in cases.items():
            with self.subTest(fragment=fragment):
                self.git("checkout", "--", ".")
                self.append("m/go.mod", addition)
                self.assert_fails_on(fragment)
        self.git("checkout", "--", ".")
        self.write("m/go.mod", "module example.test/m\n\ngo 1.22\n")
        self.assert_fails_on("the go lines changed")

    def test_a_requirement_may_move_to_a_tag_but_not_to_a_pseudo_version(self):
        go_mod = (self.repo / "m/go.mod").read_text(encoding="utf-8")
        self.write("m/go.mod", go_mod.replace("v1.2.0", "v1.3.0"))
        failures, reviews = self.guard()
        self.assertEqual(failures, [])
        self.assertEqual(reviews, ["m/go.mod: example.test/dep v1.2.0 -> v1.3.0"])
        self.write("m/go.mod", go_mod.replace("v1.2.0", "v1.2.1-0.20260101000000-abcdefabcdef"))
        self.assert_fails_on("example.test/dep moved from the tag v1.2.0 to the pseudo-version")

    # One test per way round the guard that review found (capsule-evidence#1165).

    def commit(self, message="more"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        self.base = self.git("rev-parse", "HEAD")

    def test_gitattributes_cannot_hide_an_added_line(self):
        self.write(".gitattributes", "*.go -diff\n")
        self.append("m/lib.go", "\nvar _ = 1 //nolint:unused\n")
        self.assert_fails_on("lint suppression added in m/lib.go")

    def test_a_value_receiver_made_a_pointer_receiver_is_a_change(self):
        self.append("m/lib.go", "\nfunc (o Options) Label() string { return o.Name }\n")
        self.commit()
        self.write("m/lib.go", (self.repo / "m/lib.go").read_text().replace("(o Options)", "(o *Options)"))
        self.assert_fails_on("exported identifiers removed or changed")

    def test_a_variable_without_a_written_type_that_changes_type_is_a_change(self):
        self.append("m/lib.go", '\nvar Names = []string{"a"}\n\nvar ErrNo = errorString("no")\n\ntype errorString string\n')
        self.commit()
        lib = (self.repo / "m/lib.go").read_text()
        self.write("m/lib.go", lib.replace('errorString("no")', 'errorString("none")').replace('{"a"}', '{"b"}'))
        self.assert_clean()
        self.write("m/lib.go", lib.replace('[]string{"a"}', '[1]string{"a"}'))
        self.assert_fails_on("exported identifiers removed or changed")

    def test_a_tag_of_an_unexported_or_local_wire_struct_is_compared(self):
        self.append("m/lib.go", '\ntype wire struct {\n\tID string `json:"id"`\n}\n'
                    '\nfunc encode() any {\n\ttype local struct {\n\t\tN int `json:"n"`\n\t}\n\treturn local{}\n}\n'
                    '\nvar _ = []any{wire{}, encode}\n')
        self.commit()
        lib = (self.repo / "m/lib.go").read_text()
        for old, new in (('`json:"id"`', '`json:"ident"`'), ('`json:"n"`', '`json:"count"`')):
            with self.subTest(old=old):
                self.write("m/lib.go", lib.replace(old, new))
                self.assert_fails_on("exported identifiers removed or changed")

    def test_one_of_two_equal_wire_shapes_that_changes_is_a_change(self):
        shape = '\nfunc f%d() any {\n\treturn struct {\n\t\tN int `json:"n"`\n\t}{}\n}\n'
        self.append("m/lib.go", "\ntype T struct{}\n\nvar _ = []any{f1, f2}\n" + shape % 1 + shape % 2)
        self.commit()
        lib = (self.repo / "m/lib.go").read_text()
        self.write("m/lib.go", lib.replace('`json:"n"`', '`json:"m"`', 1))
        self.assert_fails_on("exported identifiers removed or changed")

    def test_a_custom_marshaller_that_writes_something_else_is_a_change(self):
        body = '\nfunc (o Options) MarshalJSON() ([]byte, error) { return []byte(`{"name":1}`), nil }\n'
        self.append("m/lib.go", body)
        self.commit()
        self.write("m/lib.go", (self.repo / "m/lib.go").read_text().replace('{"name":1}', '{"label":1}'))
        self.assert_fails_on("exported identifiers removed or changed")

    def test_a_constant_inserted_before_an_implicit_one_is_a_change(self):
        self.append("m/lib.go", "\nconst (\n\tA = iota\n\tB\n)\n")
        self.commit()
        lib = (self.repo / "m/lib.go").read_text()
        self.write("m/lib.go", lib.replace("\tA = iota\n", "\tA = iota\n\tmid\n"))
        self.assert_fails_on("exported identifiers removed or changed")

    def test_a_quote_or_a_tab_in_a_name_does_not_escape_the_sealed_paths(self):
        for name in ('vectors/a"b.json', "vectors/a\\b.json", "vectors/a\tb.json"):
            with self.subTest(name=name):
                self.write(name, "{}\n")
                self.assert_fails_on("sealed path changed (A): vectors/")
                self.git("add", "-A")
                self.assert_fails_on("sealed path changed (A): vectors/")
                self.git("reset", "-q")
                (self.repo / name).unlink()

    def test_a_parity_table_changed_without_the_name_is_not_a_row_for_it(self):
        self.append("m/lib.go", "\n// New is new.\nfunc New() int { return 1 }\n")
        self.append("docs/PARITY.tsv", "something else\n")
        self.assert_fails_on("new exported identifiers without a row in docs/PARITY.tsv: New")

    def test_tests_under_testdata_or_a_nested_module_hide_no_deleted_test(self):
        self.write("m/lib_test.go", 'package m\n')
        for where in ("m/testdata/x_test.go", "m/nested/x_test.go", "m/_x/x_test.go"):
            self.write(where, "package x\n\nfunc TestDummy(t *testing.T) {}\n")
        self.write("m/nested/go.mod", "module example.test/nested\n\ngo 1.21\n")
        self.assert_fails_on("fewer Test functions than at the base (0 < 1)")

    def test_writing_out_the_type_of_a_variable_is_not_a_change(self):
        self.append("m/lib.go", '\nvar Names = []string{"a"}\n\nvar Word = "w"\n\nvar Opt = &Options{}\n')
        self.commit()
        self.append("m/lib.go", '\nvar Two = [...]string{"a", "b"}\n\nvar Keyed = [...]string{2: "x", "y", 0: "z"}\n')
        self.commit()
        lib = (self.repo / "m/lib.go").read_text()
        for old, new in (("Names =", "Names []string ="), ("Word =", "Word string ="), ("Opt =", "Opt *Options ="),
                         ("Two =", "Two [2]string ="), ("Keyed =", "Keyed [4]string =")):
            lib = lib.replace(old, new)
        self.write("m/lib.go", lib)
        self.assert_clean()

    def test_renaming_a_private_wire_struct_is_not_a_change(self):
        self.append("m/lib.go", '\ntype wire struct {\n\tID string `json:"id"`\n}\n\nvar _ = wire{}\n')
        self.commit()
        self.write("m/lib.go", (self.repo / "m/lib.go").read_text().replace("type wire ", "type row ").replace("wire{}", "row{}"))
        self.assert_clean()

    def test_an_untracked_go_file_with_an_odd_name_is_still_read(self):
        self.write('m/a"b\\c=d.go', "package m\n\nvar _ = 1 //nolint:unused\n")
        self.assert_fails_on("lint suppression added")

    def test_removing_a_setup_hook_removes_no_test(self):
        self.append("m/lib_test.go", "\nfunc TestMain(m *testing.M) { m.Run() }\n")
        self.commit()
        lib = (self.repo / "m/lib_test.go").read_text().replace("\nfunc TestMain(m *testing.M) { m.Run() }\n", "")
        self.write("m/lib_test.go", lib)
        self.assert_clean()

    def test_a_variable_that_takes_its_type_from_the_package_follows_it(self):
        self.append("m/lib.go", '\nvar table = []string{"a"}\n\nfunc build() int { return 1 }\n'
                    "\nvar Roots = table\n\nvar Built = build()\n\nvar Copy = clone(table)\n"
                    "\nvar Made = make(map[string]int)\n\nfunc clone[T any](v T) T { return v }\n")
        self.commit()
        lib = (self.repo / "m/lib.go").read_text()
        self.write("m/lib.go", lib.replace("table", "rows"))
        self.assert_clean()
        self.write("m/lib.go", lib.replace("func build() int", "func build(n ...int) int"))
        self.assert_clean()
        for old, new in (('[]string{"a"}', "[]int{1}"), ("func build() int", "func build() int64"),
                         ("make(map[string]int)", "make(map[string]bool)")):
            with self.subTest(old=old):
                self.write("m/lib.go", lib.replace(old, new))
                self.assert_fails_on("exported identifiers removed or changed")

    def test_moving_a_message_into_a_constant_is_not_a_change(self):
        self.write("m/err.go", 'package m\n\nimport "errors"\n\nvar ErrNo = errors.New("no")\n')
        self.commit()
        self.write("m/err.go", 'package m\n\nimport "errors"\n\nconst msg = "no"\n\nvar ErrNo = errors.New(msg)\n')
        self.assert_clean()

    def test_wire_shapes_of_commands_internal_packages_and_decoders_are_compared(self):
        shape = 'type out struct {\n\tN int `json:"n"`\n}\n'
        self.write("m/cmd/c/main.go", "package main\n\n" + shape + "\nfunc main() {}\n")
        self.write("m/internal/i/i.go", "package i\n\n" + shape)
        self.append("m/lib.go", '\nfunc (o *Options) UnmarshalJSON(b []byte) error { _ = "name"; return nil }\n')
        self.commit()
        for name, old, new in (("m/cmd/c/main.go", 'json:"n"', 'json:"m"'), ("m/internal/i/i.go", 'json:"n"', 'json:"m"'),
                               ("m/lib.go", '_ = "name"', '_ = "label"')):
            with self.subTest(name=name):
                self.git("checkout", "--", ".")
                self.write(name, (self.repo / name).read_text().replace(old, new))
                self.assert_fails_on("exported identifiers removed or changed")

    def test_a_build_constraint_put_on_an_existing_file_fails_and_on_a_new_one_is_listed(self):
        self.write("m/new_test.go", "//go:build linux\n\npackage m\n")
        for staged in (False, True):
            with self.subTest(staged=staged):
                if staged:
                    self.git("add", "-A")
                self.assertEqual(self.guard(), ([], ["new file with a build constraint: m/new_test.go"]))
        self.git("reset", "-q")
        (self.repo / "m/new_test.go").unlink()
        self.write("m/lib_test.go", LIB_TEST + "\nvar fixture = `\n//go:build ignore\n`\n")
        self.assert_clean()
        self.write("m/lib_test.go", "//go:build ignore\n\n" + LIB_TEST)
        self.assert_fails_on("build constraint changed in m/lib_test.go")

    def test_space_inside_a_literal_and_a_parenthesised_receiver_are_seen(self):
        self.append("m/lib.go", '\nconst Sep = "a  b"\n\nfunc (o Options) Label() string { return "" }\n')
        self.commit()
        lib = (self.repo / "m/lib.go").read_text()
        for old, new in (('"a  b"', '"a b"'), ("(o Options)", "(o (*Options))")):
            with self.subTest(old=old):
                self.write("m/lib.go", lib.replace(old, new))
                self.assert_fails_on("exported identifiers removed or changed")

    def test_a_base_it_cannot_find_is_an_error_not_a_pass(self):
        p = subprocess.run(
            [BASH, str(GUARD_SH), str(self.repo), str(self.rules), "0" * 40],
            env=self.env, capture_output=True, text=True,
        )
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("GUARD: PASS", p.stdout)


if __name__ == "__main__":
    unittest.main()
