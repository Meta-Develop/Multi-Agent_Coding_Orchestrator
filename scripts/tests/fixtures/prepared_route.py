#!/usr/bin/python3
"""Disposable native WSL fixture, never a product executable.

Executes the actual embedded dispatch, package, preparer and pinned service.
Only passwd home/admin ownership and existing Linux prerequisites are fixtures.
Git and all preparation/registry/archive files are real under the test directory.
The test-only home/prerequisite shim is included in the fixture archive's entry;
its service member remains the exact SOURCE-bound combined service bytes.
"""
import io
import json
import os
from pathlib import Path
import pwd
import sys
import types

root = Path(__file__).absolute().parent
assert sys.argv[1:3] == ["--distribution", "Fixture Linux"]
assert sys.argv[3:7] == ["--exec", "/usr/bin/python3", "-I", "-c"]
source, operation = sys.argv[7], sys.argv[8:]
assert operation in ([], ["prepare"])
with (root / "transport-calls").open("a") as record:
    record.write(("prepare" if operation else "list") + "\n")
home = root / "home"
pwd.getpwuid = lambda uid: types.SimpleNamespace(pw_dir=str(home))
module = types.ModuleType("fixture_dispatch")
exec(compile(source, "<actual embedded WSL dispatch>", "exec"), module.__dict__)
module.ADMIN_UID = os.stat("/").st_uid
os.environ["PATH"] = "/fixture/no-legacy-wrapper"
if operation:
    envelope = json.load(sys.stdin)
    entry = envelope["sources"]["workbench-prepare.py"]
    shim = '''
# TEST ONLY: emulate passwd home and an existing Linux user manager.
service.ADMIN_UID = os.stat('/').st_uid
def home():
    return Path(%r)
def prerequisites(mars):
    return {'fixture-existing-user-manager': {'available': True}}
''' % str(home)
    envelope["sources"]["workbench-prepare.py"] = entry.replace('\nif __name__ == "__main__":', shim + '\nif __name__ == "__main__":')
    sys.exit(module.setup(io.StringIO(json.dumps(envelope))))
module.dispatch()  # Real fd-based zipapp exec; preserves the normal list stdin.
