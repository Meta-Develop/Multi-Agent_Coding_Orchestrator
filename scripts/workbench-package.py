#!/usr/bin/python3
"""Build the first-party Sessions entry; does not install or run project code."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import zipfile

SOURCE_FILES = ("workbench-prepare.py", "workbench-session.py", "workbench-SOURCE.json")


def sources():
    root = Path(__file__).absolute().parent
    return {name: (root / name).read_bytes() for name in SOURCE_FILES}


def bundle(source):
    # Git text checkouts may use CRLF. Package canonical LF bytes on every OS;
    # do not weaken the pin by accepting any other changes to source bytes.
    source = {name: (raw.encode("utf-8") if isinstance(raw, str) else raw).replace(b"\r\n", b"\n")
              for name, raw in source.items()}
    pin = json.loads(source["workbench-SOURCE.json"])
    service = source["workbench-session.py"]
    if (hashlib.sha256(service).hexdigest() != pin["sha256"]
            or hashlib.sha1(b"blob " + str(len(service)).encode() + b"\0" + service).hexdigest() != pin["git_blob"]):
        raise ValueError("Service bytes differ from workbench-SOURCE.json; review and update the source binding")
    files = {"__main__.py": source["workbench-prepare.py"], "workbench_session.py": service,
             "SOURCE.json": source["workbench-SOURCE.json"]}
    provenance = {"version": 1, "service_source": pin,
                  "sha256": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}}
    files["provenance.json"] = json.dumps(provenance, sort_keys=True, separators=(",", ":")).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, raw in sorted(files.items()):
            item = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            item.create_system = 3  # Canonical Unix metadata even when built on Windows.
            item.external_attr = 0o100600 << 16
            archive.writestr(item, raw)
    return output.getvalue(), provenance


def build(destination):
    raw, _ = bundle(sources())
    with open(destination, "xb") as output:
        output.write(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", help="New .pyz artifact, outside the selected project")
    build(parser.parse_args().output)
