"""The list of candidate packages of Study 11 and the reading rules of its runner. Offline, no compiler and no checker."""
import hashlib
import lzma

import pytest

from scripts import prepare_width_candidates as candidates
from scripts import run_width_study as study

INVENTORY = {"projects": ["alice/jsonsl", "zopfli"], "owners": ["bob"]}


def test_earlier_projects_owners_and_sealed_names_are_excluded():
    names, owners = candidates.previous_names(INVENTORY)
    reason = lambda name, home="": candidates.exclusion(name, {"Homepage": home}, names, owners)
    assert reason("jsonsl") == reason("libzopfli2") == "earlier_project"
    assert reason("other", "https://github.com/bob/other") == "earlier_author_family"
    assert reason("other", "https://github.com/Alice/other") == "earlier_author_family"
    assert reason("other", "https://github.com/carol/zopfli.git") == "earlier_project"
    assert reason("libb64") == reason("utf8proc") == "sealed_name"
    assert reason("other", "https://github.com/carol/other") is None


def test_units_with_main_tests_and_bundled_code_are_left_out():
    assert candidates.unit_reason("src/a.c", "int f(int x) { return x; }") is None
    assert candidates.unit_reason("src/a.c", "/* main() { */ int f(int x) { return x; }") is None
    assert candidates.unit_reason("src/a.c", "int main(void) { return 0; }") == "defines_main"
    assert candidates.unit_reason("tests/a.c", "") == "excluded_directory"
    assert candidates.unit_reason("third_party/z/a.c", "") == "bundled_code"
    assert candidates.unit_reason("src/base64.c", "") == "excluded_file_name"


def snapshot(folder, tamper=False):
    sources = "\n\n".join("Package: %s\nVersion: 1\nDirectory: pool/%s\nChecksums-Sha256:\n %s %d %s_1.orig.tar.gz\n" % (
        name, name, "0" * 64, size, name) for name, size in (("alpha", 10), ("beta", 9_000_000), ("jsonsl", 10), ("gamma", 10), ("mixed", 10)))
    packages = "\n\n".join("Package: %s\nTag: implemented-in::%s\n" % row for row in (
        ("alpha", "c"), ("beta", "c"), ("jsonsl", "c"), ("gamma", "c"), ("mixed", "c, implemented-in::python")))
    lines = []
    for name, text in (("main/source/Sources.xz", sources), ("main/binary-amd64/Packages.xz", packages)):
        data = lzma.compress(text.encode())
        (folder / name.rsplit("/", 1)[1]).write_bytes(data + (b"x" if tamper else b""))
        lines.append(" %s %d %s" % (hashlib.sha256(data).hexdigest(), len(data), name))
    (folder / "Release").write_text("Codename: test\nSHA256:\n" + "\n".join(lines) + "\n", encoding="utf-8")


def test_list_is_ordered_by_hash_and_keeps_the_reason_of_exclusions(tmp_path):
    snapshot(tmp_path)
    listing = candidates.make_list(tmp_path, INVENTORY)
    rows = {r["package"]: r for r in listing["packages"]}
    assert set(rows) == {"alpha", "beta", "gamma", "jsonsl"}
    assert rows["beta"]["excluded"] == "archive_too_large" and rows["jsonsl"]["excluded"] == "earlier_project"
    ranked = sorted((r for r in rows.values() if r.get("rank")), key=lambda r: r["rank"])
    assert [r["package"] for r in ranked] == sorted(("alpha", "gamma"), key=lambda n: hashlib.sha256((candidates.SALT + n).encode()).hexdigest())


def test_changed_index_is_refused(tmp_path):
    snapshot(tmp_path, tamper=True)
    with pytest.raises(ValueError, match="differs from the release file"):
        candidates.make_list(tmp_path, INVENTORY)


@pytest.mark.parametrize("time, verified, rule", [
    ((0.06, 0.09), (0.0, 0.0), "relevant"), ((0.0, 0.01), (0.03, 0.05), "relevant"),
    ((0.0, 0.04), (0.0, 0.01), "within the margins"), ((0.03, 0.06), (0.0, 0.0), "not decided"),
    ((0.0, 0.01), (0.0, 0.03), "not decided")])
def test_headroom_rule(time, verified, rule):
    stats = {"D_t(CU,OU)": {"lower90": time[0], "upper90": time[1]}, "D_v(OU,CU)": {"lower90": verified[0], "upper90": verified[1]}}
    assert study.headroom_rule(stats, "CU", "OU") == rule


def test_reference_is_the_order_with_more_decided_trials_and_then_less_time():
    total = {"FU": {"verified": 5, "charged_seconds": 9.0}, "CU": {"verified": 4, "charged_seconds": 1.0}}
    assert study.better_order(total, ("FU", "CU")) == "FU"
    total["CU"]["verified"] = 5
    assert study.better_order(total, ("FU", "CU")) == "CU"
