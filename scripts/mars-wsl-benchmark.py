#!/usr/bin/env python3
"""Bounded, opt-in filesystem microbenchmark; Python 3.9+, no dependencies.

Planning is offline. Execution requires Linux, two existing caller-private
parents outside repositories, and observed DrvFs/9p versus ext4 mounts. No Cargo,
mount, cache eviction, repository, process-management or recursive cleanup tools
are invoked. Timings describe this workload only, not supervised-run qualification.
"""

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import PurePosixPath
import re
import stat
import statistics
import sys
import time
import uuid


SCHEMA = "mars-wsl-benchmark-v1"
PAYLOAD = b"x" * 128
MAX_MOUNTINFO_BYTES = 4 * 1024 * 1024
MAX_MOUNTINFO_LINE_BYTES = 4096


class Refusal(ValueError):
    """Unknown or unsafe benchmark input; leave uncertain objects alone."""


def require(condition, message):
    if not condition:
        raise Refusal(message)


def target_path(value):
    require(value.startswith("/") and not value.startswith("//") and
            "\\" not in value and not any(ord(c) < 32 for c in value),
            "Targets must be absolute Linux paths without controls or aliases")
    parts = value.split("/")[1:]
    require(all(p and p not in (".", "..", ".git", ".maco", ".agents") for p in parts),
            "Root, traversal, empty components and control directories are refused")
    return value


def plan(drvfs_parent, ext4_parent, files=256, samples=5,
         min_ratio=2.0, min_saved_seconds=0.25):
    parents = [target_path(p) for p in (drvfs_parent, ext4_parent)]
    a, b = map(PurePosixPath, parents)
    require(a != b and a not in b.parents and b not in a.parents,
            "Targets must be distinct and non-overlapping")
    require(type(files) is int and 1 <= files <= 4096, "files must be 1..4096")
    require(type(samples) is int and 3 <= samples <= 15, "samples must be 3..15")
    require(math.isfinite(min_ratio) and 1 < min_ratio <= 1000,
            "min-ratio must be finite and >1..1000")
    require(math.isfinite(min_saved_seconds) and 0 <= min_saved_seconds <= 3600,
            "min-saved-seconds must be finite and 0..3600")
    return {"schema": SCHEMA, "mode": "plan", "targets": dict(zip(("drvfs", "ext4"), parents)),
            "files": files, "samples": samples, "payload_bytes_per_file": len(PAYLOAD),
            "max_file_creations": 2 * files * samples,
            "criterion": {"min_ratio": min_ratio, "min_saved_seconds": min_saved_seconds,
                          "metric": "median_create_stat_delete_seconds",
                          "rule": "ratio >= min_ratio AND saved_seconds >= min_saved_seconds"},
            "cargo": "not measured", "qualification": "not established"}


def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


def read_mountinfo():
    """Bound the proc stream in bytes, including every per-sample refresh."""
    with open("/proc/self/mountinfo", "rb") as handle:
        raw = handle.read(MAX_MOUNTINFO_BYTES + 1)
    require(0 < len(raw) <= MAX_MOUNTINFO_BYTES,
            "mountinfo missing or exceeds 4 MiB bounded read")
    try:
        return raw.decode("utf-8")
    except UnicodeError as error:
        raise Refusal("mountinfo is not valid UTF-8") from error


def mount_path(value):
    require(not re.search(r"\\(?!040|011|012|134)", value), "Invalid mountinfo path escape")
    decoded = unescape_mount(value)
    require(decoded.startswith("/") and
            (decoded == "/" or all(part and part not in (".", "..")
                                   for part in decoded.split("/")[1:])),
            "Invalid mountinfo path")
    return decoded


def mount_observation(path, mountinfo):
    """Reject malformed/ambiguous records before selecting the longest match."""
    require(0 < len(mountinfo) <= MAX_MOUNTINFO_BYTES and
            len(mountinfo.encode("utf-8")) <= MAX_MOUNTINFO_BYTES,
            "mountinfo missing or exceeds 4 MiB parse bound")
    matches = []
    ids = set()
    lines = mountinfo.split("\n")
    if lines[-1] == "":
        lines.pop()
    for line in lines:
        fields = line.split(" ")
        try:
            split = fields.index("-")
            require(split >= 6 and len(fields) == split + 4 and all(fields) and
                    len(line.encode("utf-8")) <= MAX_MOUNTINFO_LINE_BYTES and
                    not any(ord(char) < 32 or ord(char) == 127 for char in line) and
                    re.fullmatch(r"[0-9]{1,20}", fields[0]) is not None and int(fields[0]) > 0 and
                    re.fullmatch(r"[0-9]{1,20}", fields[1]) is not None and
                    re.fullmatch(r"[0-9]+:[0-9]+", fields[2]) is not None,
                    "Malformed /proc/self/mountinfo")
            mount_id = int(fields[0])
            require(mount_id not in ids, "Duplicate mount ID in mountinfo")
            ids.add(mount_id)
            mount_path(fields[3])
            mountpoint = mount_path(fields[4])
            if path == mountpoint or path.startswith(mountpoint.rstrip("/") + "/"):
                matches.append({"mount_id": fields[0], "mountpoint": mountpoint,
                                "filesystem": fields[split + 1],
                                "source": unescape_mount(fields[split + 2]),
                                "mount_options": fields[5],
                                "superblock_options": fields[split + 3],
                                "options": [fields[5], fields[split + 3]]})
        except Refusal:
            raise
        except (ValueError, IndexError):
            raise Refusal("Malformed /proc/self/mountinfo")
    require(bool(matches), "No observed mount for " + path)
    longest = max(len(row["mountpoint"]) for row in matches)
    selected = [row for row in matches if len(row["mountpoint"]) == longest]
    require(len(selected) == 1, "Ambiguous mountpoint observations for " + path)
    return selected[0]


def validate_mount(row, label):
    # Combine both mountinfo option columns once, including 9p aname parameters.
    tokens = re.split(r"[,;]", ",".join(row["options"]))
    pairs = [token.partition("=") for token in tokens]
    require("rw" in tokens and not any(key == "ro" or (key == "rw" and separator)
                                       for key, separator, value in pairs),
            "Read-only/conflicting/unknown mount refused")
    if label == "ext4":
        require(row["filesystem"] == "ext4", "ext4 target is not observed ext4")
        require(row["mountpoint"] != "/", "Use a separate ext4 mount, never the distro root")
    else:
        anames = [token for token in tokens if token.partition("=")[0] == "aname"]
        require(row["filesystem"] == "drvfs" or
                (row["filesystem"] == "9p" and anames == ["aname=drvfs"]),
                "DrvFs target is not observed DrvFs/9p")
        require(not anames or anames == ["aname=drvfs"], "Conflicting DrvFs aname options")
        masks = [value if separator else "" for key, separator, value in pairs if key == "umask"]
        require(tokens.count("metadata") == 1 and
                not any(key == "nometadata" or (key == "metadata" and separator) or
                        key in ("fmask", "dmask") for key, separator, value in pairs) and
                len(masks) == 1 and re.fullmatch(r"[0-7]+", masks[0]) is not None and
                masks[0].lstrip("0") == "77",
                "DrvFs requires unambiguous metadata, one octal umask=077, no nometadata/fmask/dmask; no fallback")


def identity(info):
    return info.st_dev, info.st_ino


def refuse_repository(directory):
    try:
        os.stat(".git", dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise Refusal("Benchmark targets must be outside repositories")
    # Bare Git repositories have no .git entry. Conservative layout detection
    # avoids executing git or trusting repository configuration/hooks.
    try:
        for name in ("HEAD", "objects", "refs"):
            os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise Refusal("Benchmark target is inside a possible bare Git repository")


def open_parent(path):
    """Walk held descriptors, reject links and any repository ancestor."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    current = os.open("/", flags)
    try:
        for component in path.split("/")[1:]:
            refuse_repository(current)
            child = os.open(component, flags, dir_fd=current)
            os.close(current)
            current = child
        refuse_repository(current)
        info = os.fstat(current)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "Target parent must belong to caller and have mode 0700")
        return current
    except BaseException:
        os.close(current)
        raise


class Tree:
    """Flat private tree: never recursively delete, adopt or discover victims."""

    def __init__(self, parent):
        self.parent = parent
        self.name = "mars-benchmark-" + uuid.uuid4().hex
        self.fd = None
        self.files = {}
        os.mkdir(self.name, 0o700, dir_fd=parent)
        self.info = os.stat(self.name, dir_fd=parent, follow_symlinks=False)
        self.fd = os.open(self.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            require(identity(os.fstat(self.fd)) == identity(self.info), "New tree identity changed")
        except BaseException:
            os.close(self.fd)
            raise

    def check(self):
        info = os.stat(self.name, dir_fd=self.parent, follow_symlinks=False)
        require(stat.S_ISDIR(info.st_mode) and identity(info) == identity(self.info),
                "Benchmark tree replaced; refusing cleanup")

    def create(self, name):
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=self.fd)
        try:
            self.files[name] = identity(os.fstat(fd))
            require(os.write(fd, PAYLOAD) == len(PAYLOAD), "Short benchmark write")
        finally:
            os.close(fd)

    def remove(self, name):
        info = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                identity(info) == self.files[name], "Benchmark file identity changed; refusing cleanup")
        os.unlink(name, dir_fd=self.fd)
        del self.files[name]

    def close(self):
        try:
            self.check()
            for name in list(self.files):
                self.remove(name)
            # rmdir refuses unknown children; no recursive/prefix cleanup.
            os.rmdir(self.name, dir_fd=self.parent)
        finally:
            os.close(self.fd)


def sample(parent, count):
    tree = Tree(parent)
    names = ["file-%04d" % i for i in range(count)]
    try:
        start = time.perf_counter_ns()
        for name in names:
            tree.create(name)
        created = time.perf_counter_ns()
        for name in names:
            info = os.stat(name, dir_fd=tree.fd, follow_symlinks=False)
            require(identity(info) == tree.files[name] and info.st_size == len(PAYLOAD),
                    "Benchmark stat identity/size mismatch")
        inspected = time.perf_counter_ns()
        tree.check()
        for name in names:
            tree.remove(name)
        deleted = time.perf_counter_ns()
        return {"create_seconds": (created - start) / 1e9,
                "stat_seconds": (inspected - created) / 1e9,
                "delete_seconds": (deleted - inspected) / 1e9,
                "total_seconds": (deleted - start) / 1e9}
    finally:
        tree.close()


def aggregate(rows, criterion):
    require(set(rows) == {"drvfs", "ext4"}, "Both measured targets are required")
    medians = {}
    for label, samples in rows.items():
        require(len(samples) >= 3, "At least three measured samples are required")
        for item in samples:
            require(set(item) == {"create_seconds", "stat_seconds", "delete_seconds", "total_seconds"}
                    and all(math.isfinite(v) and v >= 0 for v in item.values()),
                    "Invalid timing sample")
        medians[label] = {key: statistics.median(row[key] for row in samples)
                          for key in samples[0]}
    a, b = (medians[label]["total_seconds"] for label in ("drvfs", "ext4"))
    ratio = a / b if b else None
    saved = a - b
    triggered = ratio is not None and ratio >= criterion["min_ratio"] and saved >= criterion["min_saved_seconds"]
    return {"medians": medians, "drvfs_over_ext4_ratio": ratio,
            "saved_seconds": saved, "triggered": triggered,
            "decision": "A-prime_candidate" if triggered else "A",
            "scope": "Metadata microbenchmark only; confirm representative Cargo benefit separately"}


def execute(config):
    require(sys.platform == "linux", "Execution requires Linux/WSL; plans are offline")
    parents = {}
    observations = {}
    try:
        mountinfo = read_mountinfo()
        for label, path in config["targets"].items():
            parents[label] = open_parent(path)
            observations[label] = mount_observation(path, mountinfo)
            validate_mount(observations[label], label)
        require(identity(os.fstat(parents["drvfs"]))[0] != identity(os.fstat(parents["ext4"]))[0],
                "Targets must be on different observed filesystems")
        require(os.fstat(parents["ext4"]).st_dev != os.stat("/").st_dev,
                "ext4 target aliases the distro root filesystem")
        rows = {label: [] for label in parents}
        orders = []
        for index in range(config["samples"]):
            order = ["drvfs", "ext4"] if index % 2 == 0 else ["ext4", "drvfs"]
            orders.append(order)
            for label in order:
                # Revalidate path-to-held-directory and mount before every sample.
                fresh = open_parent(config["targets"][label])
                try:
                    require(identity(os.fstat(fresh)) == identity(os.fstat(parents[label])),
                            "Target parent identity changed")
                    current_mount = mount_observation(config["targets"][label], read_mountinfo())
                    require(current_mount == observations[label], "Target mount changed")
                    rows[label].append(sample(parents[label], config["files"]))
                finally:
                    os.close(fresh)
        return dict(config, mode="measured", observed_at=datetime.now(timezone.utc).isoformat(),
                    platform=sys.platform, kernel=os.uname().release, mounts=observations,
                    sample_order=orders, timings=rows, result=aggregate(rows, config["criterion"]),
                    cache_policy="No cache eviction or fsync; includes ambient cache/load effects")
    finally:
        for fd in parents.values():
            os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--drvfs-parent", required=True)
    parser.add_argument("--ext4-parent", required=True)
    parser.add_argument("--files", type=int, default=256)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--min-ratio", type=float, default=2.0)
    parser.add_argument("--min-saved-seconds", type=float, default=0.25)
    parser.add_argument("--execute", action="store_true", help="Otherwise emit an offline plan only")
    args = parser.parse_args(argv)
    try:
        config = plan(args.drvfs_parent, args.ext4_parent, args.files, args.samples,
                      args.min_ratio, args.min_saved_seconds)
        report = execute(config) if args.execute else config
        print(json.dumps(report, indent=2, allow_nan=False))
        return 0
    except (Refusal, OSError) as error:
        print(json.dumps({"schema": SCHEMA, "error": str(error), "qualification": "not established"}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
