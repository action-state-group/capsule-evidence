# SPDX-License-Identifier: Apache-2.0
"""Tests for release.py: version bumps, change detection and the publish guard."""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import release

SCRIPT = Path(__file__).parent / "release.py"

CONFIG = {
    "python": {"kind": "python", "manifest": "python/pyproject.toml",
               "tag_prefix": "python/v", "workflow": "publish-python.yml"},
    "ts": {"kind": "npm", "manifest": "ts/package.json",
           "tag_prefix": "ts/v", "workflow": "publish-ts.yml"},
    "crates/demo": {"kind": "cargo", "manifest": "rust/Cargo.toml", "lockfile": "rust/Cargo.lock",
                    "tag_prefix": "crates/demo-v", "workflow": "publish-rust.yml"},
}

PYPROJECT = """[build-system]
requires = ["hatchling"]

[project]
name = "demo"
version = "0.7.0"
dependencies = ["dep>=1.0"]

[tool.other]
version = "9.9.9"
"""

CARGO = """[package]
name = "demo"
version = "0.2.3"
edition = "2021"

[dependencies]
serde = { version = "1" }
"""

CARGO_LOCK = """version = 4

[[package]]
name = "demo"
version = "0.2.3"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "0.2.3"
"""


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repo with one package of each kind, committed on `main`."""
    root = tmp_path / "repo"
    for path, text in {
        ".github/releases.json": json.dumps(CONFIG),
        "python/pyproject.toml": PYPROJECT,
        "ts/package.json": json.dumps({"name": "demo", "version": "0.1.0", "private": False}, indent=2) + "\n",
        "ts/package-lock.json": json.dumps(
            {"name": "demo", "version": "0.1.0", "lockfileVersion": 3,
             "packages": {"": {"name": "demo", "version": "0.1.0"}}}, indent=2) + "\n",
        "rust/Cargo.toml": CARGO,
        "rust/Cargo.lock": CARGO_LOCK,
    }.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "one")
    return root


@pytest.mark.parametrize(
    ("kind", "current", "bump", "expected"),
    [
        ("python", "0.7.0", "patch", "0.7.1"),
        ("python", "0.7.3", "minor", "0.8.0"),
        ("python", "0.7.3", "major", "1.0.0"),
        ("python", "0.8.0rc1", "patch", "0.8.1"),
        ("npm", "1.2.3-rc.1", "minor", "1.3.0"),
    ],
)
def test_next_version(kind: str, current: str, bump: str, expected: str) -> None:
    assert release.next_version(kind, current, bump) == expected


def test_next_version_refuses_a_malformed_current_version() -> None:
    with pytest.raises(ValueError, match="not a release version"):
        release.next_version("python", "0.7", "patch")


def test_bump_python_changes_only_the_project_version(repo: Path) -> None:
    assert release.bump(repo, CONFIG["python"], "minor") == "0.8.0"
    assert (repo / "python/pyproject.toml").read_text() == PYPROJECT.replace(
        'name = "demo"\nversion = "0.7.0"', 'name = "demo"\nversion = "0.8.0"')


def test_bump_npm_updates_package_and_lockfile(repo: Path) -> None:
    assert release.bump(repo, CONFIG["ts"], "patch") == "0.1.1"
    assert json.loads((repo / "ts/package.json").read_text())["version"] == "0.1.1"
    lock = json.loads((repo / "ts/package-lock.json").read_text())
    assert lock["version"] == lock["packages"][""]["version"] == "0.1.1"


def test_bump_cargo_updates_manifest_and_own_lock_entry(repo: Path) -> None:
    assert release.bump(repo, CONFIG["crates/demo"], "major") == "1.0.0"
    assert 'version = "1.0.0"' in (repo / "rust/Cargo.toml").read_text()
    assert 'serde = { version = "1" }' in (repo / "rust/Cargo.toml").read_text()
    lock = (repo / "rust/Cargo.lock").read_text()
    assert 'name = "demo"\nversion = "1.0.0"' in lock
    assert 'name = "serde"\nversion = "0.2.3"' in lock


def test_bump_cargo_updates_path_dependents_lockfiles(repo: Path) -> None:
    """A crate used by another crate's path dependency is bumped in that lock too."""
    (repo / "book").mkdir()
    (repo / "book/Cargo.toml").write_text(CARGO.replace('name = "demo"', 'name = "book"'))
    (repo / "book/Cargo.lock").write_text(CARGO_LOCK + '\n[[package]]\nname = "book"\nversion = "0.2.3"\n')
    config = {**CONFIG, "crates/book": {"kind": "cargo", "manifest": "book/Cargo.toml",
                                        "lockfile": "book/Cargo.lock", "tag_prefix": "crates/book-v",
                                        "workflow": "publish-rust.yml"}}
    assert release.bump(repo, config["crates/demo"], "patch", config) == "0.2.4"
    book_lock = (repo / "book/Cargo.lock").read_text()
    assert 'name = "demo"\nversion = "0.2.4"' in book_lock
    assert 'name = "book"\nversion = "0.2.3"' in book_lock
    assert 'name = "serde"\nversion = "0.2.3"' in book_lock


def test_bump_refuses_an_inherited_version(repo: Path) -> None:
    (repo / "rust/Cargo.toml").write_text(CARGO.replace('version = "0.2.3"', "version.workspace = true"))
    with pytest.raises((ValueError, KeyError)):
        release.bump(repo, CONFIG["crates/demo"], "patch")


def test_changed_reports_only_packages_whose_version_moved(repo: Path) -> None:
    before = git(repo, "rev-parse", "HEAD")
    release.bump(repo, CONFIG["python"], "minor")
    (repo / "ts/README.md").write_text("docs only\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "two")
    after = git(repo, "rev-parse", "HEAD")
    assert release.changed(repo, CONFIG, before, after) == [
        ("python", "0.8.0", "python/v0.8.0", "publish-python.yml"),
    ]
    assert release.changed(repo, CONFIG, after, after) == []


@pytest.mark.parametrize("before", ["0" * 40, "1234567890abcdef1234567890abcdef12345678"])
def test_changed_refuses_an_unknown_commit(repo: Path, before: str) -> None:
    head = git(repo, "rev-parse", "HEAD")
    with pytest.raises(ValueError, match="unknown commit"):
        release.changed(repo, CONFIG, before, head)


def test_changed_reports_a_newly_added_package(repo: Path) -> None:
    before = git(repo, "rev-parse", "HEAD")
    config = {**CONFIG, "extra": {**CONFIG["python"], "manifest": "extra/pyproject.toml",
                                  "tag_prefix": "extra/v"}}
    (repo / "extra").mkdir()
    (repo / "extra/pyproject.toml").write_text(PYPROJECT)
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "add extra")
    after = git(repo, "rev-parse", "HEAD")
    assert release.changed(repo, config, before, after) == [
        ("extra", "0.7.0", "extra/v0.7.0", "publish-python.yml"),
    ]


def move_cargo_manifest(repo: Path, version: str | None = None) -> dict:
    """Move the crate to rust/demo/ in the layout's workspace and commit it."""
    config = {**CONFIG, "crates/demo": {**CONFIG["crates/demo"], "manifest": "rust/demo/Cargo.toml"}}
    (repo / "rust/demo").mkdir()
    git(repo, "mv", "rust/Cargo.toml", "rust/demo/Cargo.toml")
    (repo / "rust/Cargo.toml").write_text('[workspace]\nmembers = ["demo"]\n')
    if version is not None:
        manifest = repo / "rust/demo/Cargo.toml"
        manifest.write_text(manifest.read_text().replace('version = "0.2.3"', f'version = "{version}"', 1))
    (repo / ".github/releases.json").write_text(json.dumps(config))
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "move the crate")
    return config


def test_changed_ignores_a_manifest_that_only_moved(repo: Path) -> None:
    before = git(repo, "rev-parse", "HEAD")
    config = move_cargo_manifest(repo)
    after = git(repo, "rev-parse", "HEAD")
    assert release.changed(repo, config, before, after) == []


def test_changed_reports_a_moved_manifest_whose_version_moved(repo: Path) -> None:
    before = git(repo, "rev-parse", "HEAD")
    config = move_cargo_manifest(repo, "0.3.0")
    after = git(repo, "rev-parse", "HEAD")
    assert release.changed(repo, config, before, after) == [
        ("crates/demo", "0.3.0", "crates/demo-v0.3.0", "publish-rust.yml"),
    ]


def test_changed_without_a_previous_config_reads_the_current_paths(repo: Path) -> None:
    git(repo, "rm", "-q", ".github/releases.json")
    git(repo, "commit", "-q", "-m", "no config yet")
    before = git(repo, "rev-parse", "HEAD")
    (repo / ".github").mkdir(exist_ok=True)
    (repo / ".github/releases.json").write_text(json.dumps(CONFIG))
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "adopt the release flow")
    after = git(repo, "rev-parse", "HEAD")
    assert release.changed(repo, CONFIG, before, after) == []


@pytest.mark.parametrize(
    ("name", "tag"),
    [("python", "python/v0.7.0"), ("ts", "ts/v0.1.0"), ("crates/demo", "crates/demo-v0.2.3")],
)
def test_check_accepts_the_matching_tag_on_main(repo: Path, name: str, tag: str) -> None:
    release.check(repo, CONFIG[name], tag, main="main")


@pytest.mark.parametrize(
    ("name", "tag", "message"),
    [
        ("python", "v0.7.0", "not a python/v"),
        ("python", "go/v0.7.0", "not a python/v"),
        ("python", "ts/v0.7.0", "not a python/v"),
        ("python", "legacy-verify/v0.7.0", "not a python/v"),
        ("python", "python/v0.7", "not a python/v"),
        ("python", "python/v0.7.0 ", "not a python/v"),
        ("python", "python/v0.6.0", "does not match"),
        ("python", "python/v0.7.0rc1", "does not match"),
        ("ts", "ts/v0.1.1", "does not match"),
        ("ts", "python/v0.1.0", "not a ts/v"),
        ("crates/demo", "crates/other-v0.2.3", "not a crates/demo-v"),
        ("crates/demo", "crates/demo-v0.2.3-rc.1", "not a crates/demo-v"),
    ],
)
def test_check_rejects_foreign_and_mismatched_tags(repo: Path, name: str, tag: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        release.check(repo, CONFIG[name], tag, main="main")


def test_check_rejects_a_commit_off_main(repo: Path) -> None:
    git(repo, "checkout", "-q", "-b", "side")
    git(repo, "commit", "-q", "--allow-empty", "-m", "off main")
    with pytest.raises(ValueError, match="not an ancestor"):
        release.check(repo, CONFIG["python"], "python/v0.7.0", main="main")


def test_check_reports_an_unknown_main_as_an_error(repo: Path) -> None:
    with pytest.raises(ValueError, match="git merge-base failed"):
        release.check(repo, CONFIG["python"], "python/v0.7.0", main="origin/main")


def run_cli(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=repo, check=False,
                          capture_output=True, text=True)


def test_cli_round_trip(repo: Path) -> None:
    before = git(repo, "rev-parse", "HEAD")
    bumped = run_cli(repo, "bump", "ts", "minor")
    assert bumped.returncode == 0 and bumped.stdout == "0.2.0\n"
    git(repo, "commit", "-q", "-am", "release")
    after = git(repo, "rev-parse", "HEAD")
    listed = run_cli(repo, "changed", before, after)
    assert listed.stdout == "ts 0.2.0 ts/v0.2.0 publish-ts.yml\n"
    assert run_cli(repo, "check", "ts", "ts/v0.2.0", "--main", "main").returncode == 0
    refused = run_cli(repo, "check", "ts", "ts/v0.1.0", "--main", "main")
    assert refused.returncode == 2 and "does not match" in refused.stderr


def test_cli_rejects_an_unknown_package(repo: Path) -> None:
    result = run_cli(repo, "bump", "go", "patch")
    assert result.returncode == 2 and "unknown package" in result.stderr


STORE = """[project]
name = "store"
version = "0.1.0"
dependencies = [
    "other>=1.0,<2",
    "demo>=0.6.0,<0.8",
]

[tool.x]
pin = "demo>=0.6.0,<0.8"
"""


def with_store(repo: Path, store: str = STORE, extra: str | None = None) -> dict:
    (repo / "store").mkdir()
    (repo / "store/pyproject.toml").write_text(store)
    dependents = ["store/pyproject.toml"]
    if extra is not None:
        (repo / "store/other.toml").write_text(extra)
        dependents.append("store/other.toml")
    return {**CONFIG["python"], "dependents": dependents}


def test_bump_without_dependents_touches_only_the_package(repo: Path) -> None:
    (repo / "store").mkdir()
    (repo / "store/pyproject.toml").write_text(STORE)
    release.bump(repo, CONFIG["python"], "minor")
    assert (repo / "store/pyproject.toml").read_text() == STORE


@pytest.mark.parametrize(("bump", "bound"), [("minor", "demo>=0.6.0,<0.9"), ("major", "demo>=0.6.0,<2")])
def test_bump_widens_the_dependents_ceiling_and_keeps_the_floor(repo: Path, bump: str, bound: str) -> None:
    release.bump(repo, with_store(repo), bump)
    # Only the dependency line moves, not the same text under [tool.x].
    assert (repo / "store/pyproject.toml").read_text() == STORE.replace(
        '    "demo>=0.6.0,<0.8",', f'    "{bound}",')


def test_bump_major_from_a_stable_version_widens_to_the_next_major(repo: Path) -> None:
    text = (repo / "python/pyproject.toml").read_text().replace("0.7.0", "1.2.3")
    (repo / "python/pyproject.toml").write_text(text)
    release.bump(repo, with_store(repo, STORE.replace(",<0.8", ",<2")), "major")
    assert '"demo>=0.6.0,<3"' in (repo / "store/pyproject.toml").read_text()


def test_bump_leaves_a_bound_that_already_admits_the_version(repo: Path) -> None:
    entry = with_store(repo, STORE.replace(",<0.8", ",<0.9"))
    release.bump(repo, entry, "minor")  # 0.8.0 is below <0.9
    assert (repo / "store/pyproject.toml").read_text() == STORE.replace(",<0.8", ",<0.9")


def test_bump_patch_leaves_the_ceiling_and_does_not_rewrite_the_file(repo: Path) -> None:
    entry = with_store(repo)
    store = repo / "store/pyproject.toml"
    store.chmod(0o444)  # a write would fail
    release.bump(repo, entry, "patch")  # 0.7.1 is below <0.8
    assert store.read_text() == STORE


def test_zero_padding_does_not_widen_needlessly() -> None:
    pyproject = '[project]\ndependencies = ["demo>=0.1,<0.19"]\n'
    assert release.widen_dependent(pyproject, "demo", "0.18.4", "s") == pyproject
    assert "<0.20" in release.widen_dependent(pyproject, "demo", "0.19.0", "s")


@pytest.mark.parametrize("store", [
    '[project]\ndependencies = ["other>=1"]\n',
    '[project]\ndependencies = ["demo>=0.6.0"]\n',
    '[project]\ndependencies = ["demo>=0.6.0,<=0.8"]\n',
    '[project]\ndependencies = ["demo>=0.6.0,<0.8,<0.9"]\n',
    '[project]\ndependencies = ["demo[x]>=0.6.0,<0.8"]\n',
    '[project]\ndependencies = ["demo>=0.6.0,<0.8", "Demo>=0.6.0,<0.8"]\n',
    '[project]\nname = "store"\n',
    '[project]\ndependencies = ["demo<0.8"]\n',
    '[project]\ndependencies = ["demo>=0.5,>=0.6.0,<0.8"]\n',
    "[project]\n# \"demo>=0.6.0,<0.8\"\ndependencies = ['demo>=0.6.0,<0.8']\n",
])
def test_bump_fails_loudly_on_a_missing_or_malformed_dependency(repo: Path, store: str) -> None:
    with pytest.raises(ValueError, match="store/pyproject.toml"):
        release.bump(repo, with_store(repo, store), "minor")


def test_a_failed_dependent_leaves_every_file_untouched(repo: Path) -> None:
    entry = with_store(repo, extra='[project]\ndependencies = ["demo>=0.6.0"]\n')
    with pytest.raises(ValueError, match="other.toml"):
        release.bump(repo, entry, "minor")
    assert (repo / "python/pyproject.toml").read_text() == PYPROJECT
    assert (repo / "store/pyproject.toml").read_text() == STORE


def test_dependents_are_refused_on_other_kinds(repo: Path) -> None:
    with pytest.raises(ValueError, match="python entries only"):
        release.bump(repo, {**CONFIG["ts"], "dependents": ["x"]}, "minor")


def test_cli_bump_widens_dependents(repo: Path) -> None:
    config = json.loads((repo / ".github/releases.json").read_text())
    config["python"] = with_store(repo)
    (repo / ".github/releases.json").write_text(json.dumps(config))
    result = run_cli(repo, "bump", "python", "minor")
    assert result.returncode == 0 and result.stdout == "0.8.0\n"
    assert '"demo>=0.6.0,<0.9"' in (repo / "store/pyproject.toml").read_text()


def test_python_store_release_tags_follow_the_repository_config(repo: Path) -> None:
    """The real releases.json gives capsule-evidence-store its own tag namespace."""
    config = json.loads((Path(__file__).parent / "releases.json").read_text())
    entry = config["python-store"]
    (repo / "python-store").mkdir()
    (repo / "python-store/pyproject.toml").write_text(PYPROJECT.replace("0.7.0", "0.0.1"))
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "store")
    release.check(repo, entry, "python-store/v0.0.1", "HEAD", "HEAD")
    for tag in ("python/v0.0.1", "python-store/v0.0.1.dev0", "python-store/v0.0.2"):
        with pytest.raises(ValueError):
            release.check(repo, entry, tag, "HEAD", "HEAD")


def test_python_store_and_python_release_independently(repo: Path) -> None:
    config = json.loads((Path(__file__).parent / "releases.json").read_text())
    config = {name: config[name] for name in ("python", "python-store")}
    (repo / "python-store").mkdir()
    (repo / "python-store/pyproject.toml").write_text(
        PYPROJECT.replace("0.7.0", "0.0.1.dev0").replace('"dep>=1.0"', '"demo>=0.6.0,<0.8"'))
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "store")
    before = git(repo, "rev-parse", "HEAD")
    # Registering the entry alone releases nothing.
    assert release.changed(repo, config, before, before) == []
    release.bump(repo, config["python"], "minor")
    # The python release widens the store's capsule-evidence ceiling, not its version.
    assert '"demo>=0.6.0,<0.9"' in (repo / "python-store/pyproject.toml").read_text()
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "python")
    after = git(repo, "rev-parse", "HEAD")
    assert release.changed(repo, config, before, after) == [
        ("python", "0.8.0", "python/v0.8.0", "publish-python.yml"),
    ]
    store = repo / "python-store/pyproject.toml"
    store.write_text(store.read_text().replace("0.0.1.dev0", "0.0.1"))
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "store release")
    assert release.changed(repo, config, after, git(repo, "rev-parse", "HEAD")) == [
        ("python-store", "0.0.1", "python-store/v0.0.1", "publish-python-store.yml"),
    ]


# --- release notes: each package's own changelog, linked at its tag ---------

import release_notes  # noqa: E402  (after sys.path setup above)

REPO_ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = "org/repo"


@pytest.mark.parametrize(
    ("package", "version", "tag", "changelog"),
    [
        ("crates/capsule-emit", "0.0.17", "crates/capsule-emit-v0.0.17", "rust/capsule-emit/CHANGELOG.md"),
        ("crates/capsule-emit-artifact", "0.0.5", "crates/capsule-emit-artifact-v0.0.5",
         "rust/capsule-emit-artifact/CHANGELOG.md"),
        ("crates/capsule-emit-store", "0.0.2", "crates/capsule-emit-store-v0.0.2",
         "rust/capsule-emit-store/CHANGELOG.md"),
        ("python-store", "0.3.0", "python-store/v0.3.0", "python-store/CHANGELOG.md"),
        ("python", "1.2.3", "python/v1.2.3", "CHANGELOG.md"),
        ("ts", "1.0.0", "ts/v1.0.0", "CHANGELOG.md"),
    ],
)
def test_release_notes_link_the_packages_own_changelog_at_its_tag(
    tmp_path: Path, package: str, version: str, tag: str, changelog: str
) -> None:
    # The real releases.json over a committed stand-in tree: the check runs from
    # copies of the repository that are not git checkouts.
    config = (REPO_ROOT / ".github/releases.json").read_text()
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/releases.json").write_text(config)
    for entry in json.loads(config).values():
        (tmp_path / entry["changelog"]).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / entry["changelog"]).write_text("# Changelog\n")
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "one")
    text = release_notes.notes(tmp_path, package, version, tag, "HEAD", REPOSITORY)
    assert text == (
        f"{package} {version}. See [{changelog}]"
        f"(https://github.com/{REPOSITORY}/blob/refs/tags/{tag}/{changelog})."
    )


def test_every_configured_changelog_is_a_file_in_the_tree() -> None:
    config = json.loads((REPO_ROOT / ".github/releases.json").read_text())
    for name, entry in config.items():
        assert (REPO_ROOT / entry["changelog"]).is_file(), name


def test_release_notes_refuse_a_missing_key_or_file_or_package(repo: Path) -> None:
    with pytest.raises(ValueError, match="no changelog path"):
        release_notes.notes(repo, "python", "0.7.0", "python/v0.7.0", "HEAD", REPOSITORY)
    config = json.loads((repo / ".github/releases.json").read_text())
    config["python"]["changelog"] = "NOPE.md"
    (repo / ".github/releases.json").write_text(json.dumps(config))
    with pytest.raises(ValueError, match="not a file"):
        release_notes.notes(repo, "python", "0.7.0", "python/v0.7.0", "HEAD", REPOSITORY)
    config["python"]["changelog"] = "python"  # a directory, not a file
    (repo / ".github/releases.json").write_text(json.dumps(config))
    with pytest.raises(ValueError, match="not a file"):
        release_notes.notes(repo, "python", "0.7.0", "python/v0.7.0", "HEAD", REPOSITORY)
    with pytest.raises(ValueError, match="unknown package"):
        release_notes.notes(repo, "nope", "1", "nope/v1", "HEAD", REPOSITORY)


def test_release_notes_cli_prints_nothing_and_fails_on_error(repo: Path) -> None:
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / ".github/release_notes.py"), "--repo", str(repo), "--commit", "HEAD",
         "--repository", REPOSITORY, "python", "0.7.0", "python/v0.7.0"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert result.stdout == ""
    assert "no changelog path" in result.stderr


def workflow_step() -> str:
    """The shell of the workflow's tag step, read without a YAML parser."""
    lines = (REPO_ROOT / ".github/workflows/tag-release.yml").read_text().splitlines()
    named = lines.index("      - name: Tag and publish changed versions")
    start = next(i for i in range(named, len(lines)) if lines[i].strip() == "run: |") + 1
    body = []
    for line in lines[start:]:
        if line.strip() and not line.startswith(" " * 10):
            break
        body.append(line[10:])
    return "\n".join(body) + "\n"


def test_the_fold_check_runs_before_the_tag_step():
    workflow = (REPO_ROOT / ".github/workflows/tag-release.yml").read_text()
    check = workflow.index('check_changelog_fold.py --releasing "$GITHUB_SHA"')
    assert check < workflow.index("- name: Tag and publish changed versions")


def run_release_step(tmp_path: Path, changelog_present: bool, uncommitted_only: bool = False) -> tuple[subprocess.CompletedProcess, list[str]]:
    """Run the real tag step for a crate bump against a local origin and a stub gh."""
    work = tmp_path / "work"
    (work / ".github").mkdir(parents=True)
    for name in ("release.py", "release_notes.py"):
        (work / ".github" / name).write_text((REPO_ROOT / ".github" / name).read_text())
    entry = {"kind": "cargo", "manifest": "rust/demo/Cargo.toml", "lockfile": "rust/Cargo.lock",
             "tag_prefix": "crates/demo-v", "workflow": "publish-rust.yml", "changelog": "rust/demo/CHANGELOG.md"}
    (work / ".github/releases.json").write_text(json.dumps({"crates/demo": entry}))
    (work / "rust/demo").mkdir(parents=True)
    (work / "rust/Cargo.lock").write_text(CARGO_LOCK)
    (work / "rust/demo/Cargo.toml").write_text(CARGO)
    if changelog_present and not uncommitted_only:
        (work / "rust/demo/CHANGELOG.md").write_text("# Changelog\n")
    git(work, "init", "-q", "-b", "main")
    git(work, "add", ".")
    git(work, "commit", "-q", "-m", "one")
    before = git(work, "rev-parse", "HEAD")
    (work / "rust/demo/Cargo.toml").write_text(CARGO.replace("0.2.3", "0.2.4"))
    git(work, "commit", "-q", "-am", "bump")
    after = git(work, "rev-parse", "HEAD")
    origin = tmp_path / "origin.git"
    git(tmp_path, "init", "-q", "--bare", str(origin))
    git(work, "remote", "add", "origin", str(origin))
    git(work, "push", "-q", "origin", "main")
    if uncommitted_only:  # on disk but not in the release commit
        (work / "rust/demo/CHANGELOG.md").write_text("# Changelog\n")
    stub = tmp_path / "bin"
    stub.mkdir()
    log = tmp_path / "gh.log"
    gh = stub / "gh"
    gh.write_text(
        '#!/bin/sh\nfor a in "$@"; do printf "[%s]" "$a"; done >> "$GH_LOG"\necho >> "$GH_LOG"\n'
        '[ "$1 $2" = "release view" ] && exit 1\nexit 0\n'
    )
    gh.chmod(0o755)
    # The workflow calls `python`. A wrapper, not a symlink: a symlink to a venv's
    # interpreter sits outside the venv and loses its site-packages (tomli below 3.11).
    python = stub / "python"
    python.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n')
    python.chmod(0o755)
    env = {
        "PATH": f"{stub}:{os.environ['PATH']}", "HOME": str(tmp_path), "GH_LOG": str(log), "GH_TOKEN": "x",
        "BEFORE": before, "GITHUB_SHA": after, "GITHUB_REPOSITORY": REPOSITORY,
        "RUNNER_TEMP": str(tmp_path), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    result = subprocess.run(
        ["bash", "-c", workflow_step()], cwd=work, env=env, capture_output=True, text=True, check=False
    )
    return result, log.read_text().splitlines() if log.exists() else []


def test_the_tag_step_passes_the_crates_own_changelog_to_the_release(tmp_path: Path) -> None:
    result, calls = run_release_step(tmp_path, changelog_present=True)
    assert result.returncode == 0, result.stderr
    create = next(call for call in calls if call.startswith("[release][create]"))
    notes = (
        "crates/demo 0.2.4. See [rust/demo/CHANGELOG.md]"
        f"(https://github.com/{REPOSITORY}/blob/refs/tags/crates/demo-v0.2.4/rust/demo/CHANGELOG.md)."
    )
    # One argument: the notes stay quoted in the workflow.
    assert f"[--notes][{notes}]" in create
    assert calls[-1] == "[workflow][run][publish-rust.yml][--ref][refs/tags/crates/demo-v0.2.4]"


@pytest.mark.parametrize("uncommitted_only", [False, True])
def test_the_tag_step_creates_no_release_and_dispatches_nothing_when_the_notes_fail(
    tmp_path: Path, uncommitted_only: bool
) -> None:
    # Absent everywhere, or present on disk but not in the release commit.
    result, calls = run_release_step(tmp_path, changelog_present=uncommitted_only, uncommitted_only=uncommitted_only)
    assert result.returncode != 0
    assert "not a file" in result.stderr
    assert not any(call.startswith(("[release][create]", "[workflow][run]")) for call in calls)


def test_release_notes_encode_url_special_characters(repo: Path) -> None:
    config = json.loads((repo / ".github/releases.json").read_text())
    config["python"]["changelog"] = "docs/Release#Notes?[x].md"
    (repo / ".github/releases.json").write_text(json.dumps(config))
    (repo / "docs").mkdir()
    (repo / "docs/Release#Notes?[x].md").write_text("# Changelog\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "odd name")
    text = release_notes.notes(repo, "python", "0.7.0", "python/v0.7.0", "HEAD", REPOSITORY)
    assert "/python/v0.7.0/docs/Release%23Notes%3F%5Bx%5D.md)" in text
    assert "[docs/Release#Notes?\\[x\\].md](" in text


def test_every_cargo_entry_is_selectable_in_prepare_and_publishable() -> None:
    # A crate in releases.json that Release · Prepare does not offer, or that
    # publish-rust.yml does not map to its published name, merges a version
    # bump whose publish then fails (capsule-evidence#959).
    config = json.loads((REPO_ROOT / ".github/releases.json").read_text())
    prepare = (REPO_ROOT / ".github/workflows/prepare-release.yml").read_text()
    publish = (REPO_ROOT / ".github/workflows/publish-rust.yml").read_text()
    options = re.search(r"options: \[([^\]]*)\]", prepare)
    assert options, "prepare-release.yml has no options list"
    offered = {o.strip() for o in options.group(1).split(",")}
    mapped = dict(re.findall(r"^\s+([a-z0-9-]+)\) crate=([a-z0-9-]+) ;;$", publish, re.M))
    cargo = {k: e for k, e in config.items() if e["kind"] == "cargo"}
    assert offered >= set(cargo), f"prepare-release.yml does not offer {set(cargo) - offered}"
    for entry in cargo.values():
        tagged = entry["tag_prefix"].removeprefix("crates/").removesuffix("-v")
        manifest = (REPO_ROOT / entry["manifest"]).read_text()
        name = re.search(r'^name = "([^"]+)"', manifest, re.M)
        assert name and mapped.get(tagged) == name.group(1), (
            f"publish-rust.yml maps {tagged} to {mapped.get(tagged)}, the manifest names {name and name.group(1)}"
        )


def test_old_name_shims_have_their_own_tag_namespaces() -> None:
    """The final notice packages of the old names (#538) are listed, exist, and share no tag with another package."""
    root = Path(__file__).parent.parent
    config = json.loads((root / ".github/releases.json").read_text())
    moved = [name for name in config if "moved" in name]
    assert sorted(moved) == [
        "crates/moved-capsule-emit", "crates/moved-capsule-emit-artifact", "python-moved", "python-moved-store", "ts-moved"]
    for name in moved:
        entry = config[name]
        assert (root / entry["manifest"]).is_file() and (root / entry["changelog"]).is_file()
        version = release.read_version(entry["kind"], (root / entry["manifest"]).read_text())
        tag = entry["tag_prefix"] + version
        assert [n for n, e in config.items() if tag.startswith(e["tag_prefix"])] == [name]


def test_standalone_lockfile_is_not_rewritten_by_another_crates_bump(repo: Path) -> None:
    """A shim workspace pins the registry release of a crate of the same name; bumping that crate leaves it alone."""
    (repo / "main").mkdir()
    (repo / "main/Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n')
    lock = '[[package]]\nname = "demo"\nversion = "0.1.0"\n'
    (repo / "main/Cargo.lock").write_text(lock)
    (repo / "shim").mkdir()
    (repo / "shim/Cargo.lock").write_text(lock)
    main = {"kind": "cargo", "manifest": "main/Cargo.toml", "lockfile": "main/Cargo.lock"}
    shim = {"kind": "cargo", "manifest": "shim/Cargo.toml", "lockfile": "shim/Cargo.lock", "standalone_lockfile": True}
    release.bump(repo, main, "patch", {"main": main, "shim": shim})
    assert 'version = "0.1.1"' in (repo / "main/Cargo.lock").read_text()
    assert (repo / "shim/Cargo.lock").read_text() == lock
