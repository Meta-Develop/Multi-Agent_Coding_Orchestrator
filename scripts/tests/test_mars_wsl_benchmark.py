"""Offline safety/planning tests. POSIX tree fixtures are not WSL qualification."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    "mars_wsl_benchmark", Path(__file__).resolve().parents[1] / "mars-wsl-benchmark.py")
BENCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BENCH)

MOUNTS = (
    "20 1 8:1 / / rw - ext4 /dev/root rw\n"
    "21 20 0:7 / /mnt/d rw - 9p D: rw,aname=drvfs;path=D:\\134;metadata;umask=077\n"
    "22 20 8:2 / /mnt/wsl/scratch rw - ext4 /dev/sdb rw\n"
)


def timing(total):
    return {"create_seconds": total / 2, "stat_seconds": total / 4,
            "delete_seconds": total / 4, "total_seconds": total}


def drvfs_record(mount_options="rw", super_options="rw,aname=drvfs;metadata;umask=077", filesystem="9p"):
    return "21 20 0:7 / /mnt/d %s - %s D: %s\n" % (mount_options, filesystem, super_options)


class PlanningTests(unittest.TestCase):
    def test_default_plan_never_inspects_or_executes(self):
        output = io.StringIO()
        with patch.object(BENCH, "execute", side_effect=AssertionError("execution")), \
                patch.object(BENCH.os, "open", side_effect=AssertionError("file access")), \
                redirect_stdout(output):
            code = BENCH.main(["--drvfs-parent", "/mnt/d/bench", "--ext4-parent", "/mnt/wsl/bench"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(report["mode"], "plan")
        self.assertNotIn("timings", report)
        self.assertEqual(report["max_file_creations"], 2560)
        self.assertEqual(report["qualification"], "not established")

    def test_invalid_paths(self):
        for path in ("/", "relative", "/a/../b", "/a/./b", "/a//b", "/a/",
                     "//server/path", "/repo/.git/private", "/repo/.mars/state", "/a\n/b", "C:\\bench"):
            with self.subTest(path=path), self.assertRaises(BENCH.Refusal):
                BENCH.plan(path, "/scratch/bench")

    def test_overlapping_targets(self):
        for a, b in (("/bench/a", "/bench/a"), ("/bench", "/bench/a"), ("/bench/a", "/bench")):
            with self.subTest(a=a, b=b), self.assertRaises(BENCH.Refusal):
                BENCH.plan(a, b)

    def test_bounds(self):
        for kwargs in ({"files": 0}, {"files": 4097}, {"files": True}, {"samples": 2},
                       {"samples": 16}, {"min_ratio": 1}, {"min_ratio": float("inf")},
                       {"min_saved_seconds": -1}, {"min_saved_seconds": float("nan")}):
            with self.subTest(kwargs=kwargs), self.assertRaises(BENCH.Refusal):
                BENCH.plan("/mnt/d/bench", "/scratch/bench", **kwargs)
        self.assertEqual(BENCH.plan("/a/b", "/a/b2", files=4096, samples=15)["files"], 4096)

    def test_execute_refuses_native_windows(self):
        with patch.object(BENCH.sys, "platform", "win32"), self.assertRaisesRegex(BENCH.Refusal, "Linux"):
            BENCH.execute(BENCH.plan("/mnt/d/bench", "/scratch/bench"))

    def test_cli_error_is_json(self):
        output = io.StringIO()
        with redirect_stderr(output):
            code = BENCH.main(["--drvfs-parent", "/", "--ext4-parent", "/a/b"])
        self.assertEqual(code, 2)
        self.assertIn("error", json.loads(output.getvalue()))


class ObservationTests(unittest.TestCase):
    def validate_drvfs_record(self, mount_options, super_options, filesystem="9p"):
        row = BENCH.mount_observation("/mnt/d/bench", drvfs_record(mount_options, super_options, filesystem))
        BENCH.validate_mount(row, "drvfs")
        return row

    def test_longest_mount_and_labels(self):
        drvfs = BENCH.mount_observation("/mnt/d/bench", MOUNTS)
        self.assertEqual(drvfs["filesystem"], "9p")
        BENCH.validate_mount(drvfs, "drvfs")
        ext4 = BENCH.mount_observation("/mnt/wsl/scratch/bench", MOUNTS)
        self.assertEqual(ext4["source"], "/dev/sdb")
        BENCH.validate_mount(ext4, "ext4")
        self.assertEqual(BENCH.mount_observation("/mnt/different", MOUNTS)["mountpoint"], "/")

    def test_mount_escaped_spaces(self):
        data = "30 20 8:3 / /mnt/space\\040disk rw - ext4 /dev/sdc rw\n"
        self.assertEqual(BENCH.mount_observation("/mnt/space disk/bench", data)["mountpoint"], "/mnt/space disk")

    def test_drvfs_requires_metadata_and_exact_mask(self):
        for options in ("metadata", "umask=077", "metadata;umask=022", "metadata;umask=0777"):
            with self.subTest(options=options), self.assertRaises(BENCH.Refusal):
                BENCH.validate_mount({"filesystem": "9p", "options": ["rw", "aname=drvfs;" + options]}, "drvfs")

    def test_no_filesystem_fallback(self):
        for label, fs in (("ext4", "tmpfs"), ("ext4", "9p"), ("drvfs", "ext4"), ("drvfs", "9p")):
            with self.subTest(label=label, fs=fs), self.assertRaises(BENCH.Refusal):
                BENCH.validate_mount({"filesystem": fs, "options": ["rw", "metadata", "umask=077"]}, label)

    def test_readonly_and_missing_mount_refused(self):
        with self.assertRaises(BENCH.Refusal):
            BENCH.validate_mount({"filesystem": "ext4", "options": ["ro"]}, "ext4")
        with self.assertRaises(BENCH.Refusal):
            BENCH.mount_observation("/bench", "")

    def test_distro_root_is_not_ext4_scratch(self):
        row = BENCH.mount_observation("/home/user/bench", MOUNTS)
        with self.assertRaisesRegex(BENCH.Refusal, "distro root"):
            BENCH.validate_mount(row, "ext4")

    def test_valid_options_in_both_columns_and_semicolon_parameters(self):
        for mount, superblock, filesystem in (
                ("rw", "rw,aname=drvfs;metadata;umask=077", "9p"),
                ("rw,aname=drvfs,metadata,umask=0077", "rw", "9p"),
                ("rw,metadata", "rw,aname=drvfs;umask=77", "9p"),
                ("rw,umask=077", "rw,aname=drvfs;metadata", "9p"),
                ("rw,metadata,umask=077", "rw", "drvfs")):
            with self.subTest(mount=mount, superblock=superblock, filesystem=filesystem):
                row = self.validate_drvfs_record(mount, superblock, filesystem)
                self.assertEqual(row["mount_options"], mount)
                self.assertEqual(row["superblock_options"], superblock)

    def test_permission_conflicts_and_duplicate_masks_in_either_column(self):
        for extra in ("nometadata", "nometadata=0", "metadata", "metadata=off",
                      "umask=000", "umask=022", "umask=077", "umask=0077", "umask=",
                      "umask", "umask=+077", "umask=-077", "umask=0o077", "umask=088",
                      "fmask=000", "fmask=077", "dmask=000", "dmask=077", "fmask", "dmask"):
            for column in (0, 1):
                for delimiter in (",", ";"):
                    options = ["rw", "rw,aname=drvfs;metadata;umask=077"]
                    options[column] += delimiter + extra
                    with self.subTest(extra=extra, column=column, delimiter=delimiter), \
                            self.assertRaises(BENCH.Refusal):
                        self.validate_drvfs_record(*options)

    def test_exact_drvfs_aname_required_not_substring(self):
        for aname in ("aname=linux;tag=notdrvfs", "aname=notdrvfs", "aname=drvfs-extra",
                      "tag=drvfs", "aname=DRVFS", "aname=drvfs;aname=linux",
                      "aname=drvfs;aname=drvfs"):
            for column in (0, 1):
                options = ["rw,metadata,umask=077", "rw"]
                options[column] += "," + aname
                with self.subTest(aname=aname, column=column), self.assertRaises(BENCH.Refusal):
                    self.validate_drvfs_record(*options)

    def test_readonly_conflicts_in_both_columns_including_semicolon_flags(self):
        for filesystem in ("9p", "ext4"):
            for extra in ("ro", "ro=1", "rw=1"):
                for column in (0, 1):
                    for delimiter in (",", ";"):
                        options = ["rw", "rw,aname=drvfs;metadata;umask=077"]
                        options[column] += delimiter + extra
                        data = drvfs_record(*options, filesystem=filesystem)
                        row = BENCH.mount_observation("/mnt/d/bench", data)
                        with self.subTest(filesystem=filesystem, extra=extra, column=column,
                                          delimiter=delimiter), self.assertRaises(BENCH.Refusal):
                            BENCH.validate_mount(row, "drvfs" if filesystem == "9p" else "ext4")

    def test_duplicate_mount_ids_even_outside_target_are_refused(self):
        for duplicate in (MOUNTS.splitlines()[1] + "\n",
                          "21 20 8:3 / /unrelated rw - ext4 /dev/sdc rw\n",
                          "021 20 8:3 / /unrelated rw - ext4 /dev/sdc rw\n"):
            with self.subTest(duplicate=duplicate), self.assertRaisesRegex(BENCH.Refusal, "Duplicate mount ID"):
                BENCH.mount_observation("/mnt/d/bench", MOUNTS + duplicate)

    def test_tied_mountpoints_refused_in_either_order(self):
        overmount = "23 20 8:3 / /mnt/d rw - ext4 /dev/sdc rw\n"
        for data in (MOUNTS + overmount, overmount + MOUNTS):
            with self.subTest(data=data), self.assertRaisesRegex(BENCH.Refusal, "Ambiguous"):
                BENCH.mount_observation("/mnt/d/bench", data)

    def test_malformed_records_refused_even_when_not_selected(self):
        for line in ("broken", "21 20 0:7 / /unrelated rw - ext4 /dev/sdc",
                     "24 20 0:7 / /unrelated rw - ext4 /dev/sdc rw extra",
                     "0 20 0:7 / /unrelated rw - ext4 /dev/sdc rw",
                     "24 20 wrong / /unrelated rw - ext4 /dev/sdc rw",
                     "24 20 0:7 / /unrelated/../alias rw - ext4 /dev/sdc rw",
                     "24 20 0:7 / /unrelated\\057alias rw - ext4 /dev/sdc rw",
                     "24 20 0:7 / /unrelated rw\t - ext4 /dev/sdc rw"):
            with self.subTest(line=line), self.assertRaises(BENCH.Refusal):
                BENCH.mount_observation("/mnt/d/bench", MOUNTS + line + "\n")

    def test_mountinfo_parse_byte_and_line_bounds(self):
        with patch.object(BENCH, "MAX_MOUNTINFO_BYTES", len(MOUNTS.encode("utf-8"))):
            BENCH.mount_observation("/mnt/d/bench", MOUNTS)
            with self.assertRaisesRegex(BENCH.Refusal, "parse bound"):
                BENCH.mount_observation("/mnt/d/bench", MOUNTS + "\n")
        with patch.object(BENCH, "MAX_MOUNTINFO_LINE_BYTES", 16), self.assertRaises(BENCH.Refusal):
            BENCH.mount_observation("/mnt/d/bench", MOUNTS)


class MountinfoReadTests(unittest.TestCase):
    def read_fixture(self, raw, limit):
        source = io.BytesIO(raw)
        with patch.object(BENCH, "MAX_MOUNTINFO_BYTES", limit), \
                patch.object(BENCH, "open", return_value=source, create=True) as opened, \
                patch.object(source, "read", wraps=source.read) as read:
            result = BENCH.read_mountinfo()
            opened.assert_called_once_with("/proc/self/mountinfo", "rb")
            read.assert_called_once_with(limit + 1)
            return result

    def test_read_accepts_exact_byte_bound(self):
        data = MOUNTS.encode("utf-8")
        self.assertEqual(self.read_fixture(data, len(data)), MOUNTS)

    def test_read_refuses_empty_oversized_or_invalid_utf8(self):
        for data, limit in ((b"", 64), (b"x" * 65, 64), (b"\xff", 64)):
            with self.subTest(data=data), self.assertRaises(BENCH.Refusal):
                self.read_fixture(data, limit)


class AggregationTests(unittest.TestCase):
    def setUp(self):
        self.criterion = BENCH.plan("/a/b", "/c/d")["criterion"]

    def test_repeated_medians_and_measured_trigger(self):
        rows = {"drvfs": [timing(t) for t in (1, 100, 2)], "ext4": [timing(t) for t in (0.25, 0.5, 10)]}
        result = BENCH.aggregate(rows, self.criterion)
        self.assertEqual(result["medians"]["drvfs"]["total_seconds"], 2)
        self.assertEqual(result["drvfs_over_ext4_ratio"], 4)
        self.assertEqual(result["saved_seconds"], 1.5)
        self.assertEqual(result["decision"], "A-prime_candidate")

    def test_both_configurable_thresholds_required(self):
        rows = {"drvfs": [timing(0.2)] * 3, "ext4": [timing(0.01)] * 3}
        self.assertFalse(BENCH.aggregate(rows, self.criterion)["triggered"])
        custom = dict(self.criterion, min_saved_seconds=0.1)
        self.assertTrue(BENCH.aggregate(rows, custom)["triggered"])
        custom["min_ratio"] = 30
        self.assertFalse(BENCH.aggregate(rows, custom)["triggered"])

    def test_zero_denominator_never_invents_speedup(self):
        result = BENCH.aggregate({"drvfs": [timing(1)] * 3, "ext4": [timing(0)] * 3}, self.criterion)
        self.assertIsNone(result["drvfs_over_ext4_ratio"])
        self.assertFalse(result["triggered"])

    def test_incomplete_or_invalid_samples_refused(self):
        for rows in ({"drvfs": [timing(1)] * 3},
                     {"drvfs": [timing(1)], "ext4": [timing(1)] * 3},
                     {"drvfs": [timing(float("nan"))] * 3, "ext4": [timing(1)] * 3}):
            with self.subTest(rows=rows), self.assertRaises(BENCH.Refusal):
                BENCH.aggregate(rows, self.criterion)


class ExecutionFixtures(unittest.TestCase):
    """Mocked orchestration only; no actual Linux or WSL observations."""

    def setUp(self):
        self.config = BENCH.plan("/mnt/d/bench", "/mnt/wsl/scratch/bench", files=2, samples=3)
        fake_os = SimpleNamespace(
            fstat=lambda fd: SimpleNamespace(st_dev=fd, st_ino=fd),
            stat=lambda *a, **kw: SimpleNamespace(st_dev=99),
            uname=lambda: SimpleNamespace(release="fixture-only"), close=lambda fd: None)
        for stub in (
                patch.object(BENCH.sys, "platform", "linux"),
                patch.object(BENCH, "open_parent", side_effect=lambda path: 10 if path.startswith("/mnt/d/") else 20),
                patch.object(BENCH, "os", fake_os),
                patch.object(BENCH, "open", side_effect=lambda *a, **kw: io.BytesIO(MOUNTS.encode("utf-8")), create=True)):
            stub.start()
            self.addCleanup(stub.stop)
        self.close = patch.object(BENCH.os, "close").start()
        self.addCleanup(patch.stopall)

    def test_alternates_order_and_retains_raw_samples(self):
        with patch.object(BENCH, "sample", side_effect=lambda fd, count: timing(2 if fd == 10 else 0.5)) as sample:
            result = BENCH.execute(self.config)
        self.assertEqual([call.args[0] for call in sample.call_args_list], [10, 20, 20, 10, 10, 20])
        self.assertEqual(result["mode"], "measured")
        self.assertEqual(len(result["timings"]["ext4"]), 3)
        self.assertEqual(result["result"]["decision"], "A-prime_candidate")
        self.assertEqual(result["qualification"], "not established")
        self.assertEqual(self.close.call_count, 8)

    def test_invalid_mount_never_creates_tree_and_closes_parents(self):
        with patch.object(BENCH, "validate_mount", side_effect=BENCH.Refusal("fixture mount refused")), \
                patch.object(BENCH, "sample") as sample, self.assertRaises(BENCH.Refusal):
            BENCH.execute(self.config)
        sample.assert_not_called()
        self.close.assert_called_once_with(10)

    def test_changed_parent_never_creates_tree(self):
        with patch.object(BENCH, "open_parent", side_effect=[10, 20, 11]), \
                patch.object(BENCH, "sample") as sample, self.assertRaisesRegex(BENCH.Refusal, "identity changed"):
            BENCH.execute(self.config)
        sample.assert_not_called()
        self.assertEqual(sorted(call.args[0] for call in self.close.call_args_list), [10, 11, 20])

    def test_root_filesystem_alias_is_refused(self):
        with patch.object(BENCH.os, "stat", return_value=SimpleNamespace(st_dev=20)), \
                patch.object(BENCH, "sample") as sample, self.assertRaisesRegex(BENCH.Refusal, "aliases"):
            BENCH.execute(self.config)
        sample.assert_not_called()

    def test_real_mount_validator_refuses_before_sample_or_tree_creation(self):
        bad_records = (
            drvfs_record(super_options="rw,aname=linux;tag=notdrvfs;metadata;umask=077"),
            drvfs_record(super_options="rw,aname=drvfs;metadata;umask=077;nometadata"),
            drvfs_record(mount_options="rw,umask=000"),
            drvfs_record(mount_options="rw,umask=077"),
            drvfs_record(super_options="rw,aname=drvfs;metadata;umask=077;fmask=000"),
            drvfs_record(mount_options="rw;dmask=077"),
            drvfs_record(mount_options="rw;ro"),
        )
        original = MOUNTS.splitlines()[1] + "\n"
        bad_observations = [MOUNTS.replace(original, record) for record in bad_records]
        bad_observations += [MOUNTS + original, MOUNTS + "23 20 8:3 / /mnt/d rw - ext4 /dev/sdc rw\n"]
        for data in bad_observations:
            with self.subTest(data=data), \
                    patch.object(BENCH, "open", side_effect=lambda *a, **kw: io.BytesIO(data.encode("utf-8"))), \
                    patch.object(BENCH, "sample") as sample, patch.object(BENCH, "Tree") as tree, \
                    self.assertRaises(BENCH.Refusal):
                BENCH.execute(self.config)
            sample.assert_not_called()
            tree.assert_not_called()

    def test_every_mountinfo_refresh_is_bounded(self):
        reads = []
        def source(*args, **kwargs):
            handle = io.BytesIO(MOUNTS.encode("utf-8"))
            bounded_read = Mock(wraps=handle.read)
            handle.read = bounded_read
            reads.append(bounded_read)
            return handle
        with patch.object(BENCH, "open", side_effect=source), \
                patch.object(BENCH, "sample", return_value=timing(1)):
            BENCH.execute(self.config)
        self.assertEqual(len(reads), 7)
        for read in reads:
            read.assert_called_once_with(BENCH.MAX_MOUNTINFO_BYTES + 1)

    def test_oversized_initial_mountinfo_never_opens_targets(self):
        with patch.object(BENCH, "MAX_MOUNTINFO_BYTES", 8), \
                patch.object(BENCH, "open_parent") as parent, patch.object(BENCH, "sample") as sample, \
                self.assertRaises(BENCH.Refusal):
            BENCH.execute(self.config)
        parent.assert_not_called()
        sample.assert_not_called()

    def test_changed_mount_at_refresh_prevents_tree_creation(self):
        changed = MOUNTS.replace("21 20 0:7", "99 20 0:7")
        with patch.object(BENCH, "read_mountinfo", side_effect=[MOUNTS, changed]), \
                patch.object(BENCH, "sample") as sample, self.assertRaisesRegex(BENCH.Refusal, "mount changed"):
            BENCH.execute(self.config)
        sample.assert_not_called()
        self.assertEqual(self.close.call_count, 3)


@unittest.skipUnless(os.name == "posix", "Descriptor-relative fixtures require POSIX, not live WSL")
class PrivateTreeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.base.chmod(0o700)
        self.parent = BENCH.open_parent(str(self.base))
        self.addCleanup(os.close, self.parent)

    def test_sample_leaves_unrelated_sibling_untouched(self):
        sibling = self.base / "unrelated"
        sibling.write_text("preserve", encoding="utf-8")
        info = sibling.stat()
        result = BENCH.sample(self.parent, 3)
        self.assertEqual(list(self.base.iterdir()), [sibling])
        self.assertEqual(BENCH.identity(sibling.stat()), BENCH.identity(info))
        self.assertGreaterEqual(result["total_seconds"], 0)

    def test_exception_cleans_only_created_files(self):
        original = BENCH.Tree.create
        def fail(tree, name):
            original(tree, name)
            raise OSError("fixture interruption")
        with patch.object(BENCH.Tree, "create", fail), self.assertRaisesRegex(OSError, "interruption"):
            BENCH.sample(self.parent, 3)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_unknown_file_is_not_recursively_deleted(self):
        tree = BENCH.Tree(self.parent)
        unknown = self.base / tree.name / "foreign"
        unknown.write_text("preserve", encoding="utf-8")
        with self.assertRaises(OSError):
            tree.close()
        self.assertEqual(unknown.read_text(encoding="utf-8"), "preserve")

    def test_replaced_file_is_preserved(self):
        tree = BENCH.Tree(self.parent)
        tree.create("owned")
        path = self.base / tree.name / "owned"
        path.rename(path.with_name("saved"))
        path.write_text("replacement", encoding="utf-8")
        with self.assertRaises(BENCH.Refusal):
            tree.close()
        self.assertEqual(path.read_text(encoding="utf-8"), "replacement")

    def test_replaced_tree_is_preserved(self):
        tree = BENCH.Tree(self.parent)
        path = self.base / tree.name
        path.rename(path.with_name("saved"))
        path.mkdir()
        with self.assertRaises(BENCH.Refusal):
            tree.close()
        self.assertTrue(path.is_dir())

    def test_symlink_repo_and_nonprivate_parents_refused(self):
        linked = self.base / "linked"
        linked.symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(OSError):
            BENCH.open_parent(str(linked))
        private = self.base / "private"
        private.mkdir(mode=0o755)
        with self.assertRaises(BENCH.Refusal):
            BENCH.open_parent(str(private))
        (self.base / ".git").write_text("gitdir: elsewhere", encoding="utf-8")
        private.chmod(0o700)
        with self.assertRaises(BENCH.Refusal):
            BENCH.open_parent(str(private))

    def test_bare_repository_ancestor_refused(self):
        (self.base / "HEAD").write_text("ref: refs/heads/main", encoding="utf-8")
        (self.base / "objects").mkdir()
        (self.base / "refs").mkdir()
        child = self.base / "private"
        child.mkdir(mode=0o700)
        with self.assertRaisesRegex(BENCH.Refusal, "bare Git"):
            BENCH.open_parent(str(child))


if __name__ == "__main__":
    unittest.main()
