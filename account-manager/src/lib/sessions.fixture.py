"""Regenerate controlled envelopes from the pinned read-only producer tree.

Run: python3 account-manager/src/lib/sessions.fixture.py /path/to/canonical/tree
No live service, network, accounts, models, or application edits are used.
Only the producer's controlled Host fixtures execute, in a temporary directory.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

SHA = "9a556058642132cdcfdaa251a5dc1ccda42af26c"
output = Path(__file__).with_suffix(".json").resolve()
if len(sys.argv) != 2:
    raise SystemExit("Supply the canonical read-only Git tree path")
producer_tree = sys.argv[1]
# Keep the exact source and test package together; ordinary repository modules
# cannot shadow the pinned fixture's imports.
workspace = tempfile.TemporaryDirectory(prefix="sessions-producer-fixture-")
fixture_root = Path(workspace.name)
for relative in ("scripts/workbench-session.py", "scripts/tests/test_workbench_session.py",
                 "scripts/tests/test_workbench_actions.py", "scripts/tests/test_workbench_questions.py",
                 "scripts/tests/test_workbench_issues.py"):
    target = fixture_root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(subprocess.check_output(["/usr/bin/git", "-C", producer_tree, "show", f"{SHA}:{relative}"]))
for package in ("scripts", "scripts/tests"):
    (fixture_root / package / "__init__.py").touch()
sys.path.insert(0, str(fixture_root))

import json
from pathlib import Path
from scripts.tests.test_workbench_actions import ActionTests
from scripts.tests.test_workbench_questions import QuestionTests
from scripts.tests.test_workbench_session import SESSION, ServiceTests
from scripts.tests.test_workbench_issues import document
from unittest.mock import patch
result = {'producer_commit': '9a556058642132cdcfdaa251a5dc1ccda42af26c'}
a = ActionTests()
a.setUp()
a.fsync.side_effect = lambda fd: None
try:
    a.prepare()
    a.host.units[a.run['unit']].update(ActiveState='active', SubState='exited', ExecMainCode='1', ExecMainStatus='0', Result='success')
    result['capabilities'] = SESSION.CAPABILITIES
    result['status'] = a.request('status', run_id=a.run['run_id'])[1]
    result['preview'] = a.request('preview', run_id=a.run['run_id'], assignment_id='worker-1')[1]
    result['apply'] = a.apply(result['preview']['result'])[1]
    result['review'] = a.request('review', run_id=a.run['run_id'], assignment_id='worker-1', request_id='fixture-review')[1]
    a.host.units[a.run['unit']].update(ActiveState='failed', SubState='failed', ExecMainCode='1', ExecMainStatus='1', Result='exit-code')
    # Reproduce authenticated native denial shape. At this SHA the producer
    # deliberately drops it; the consumer must report that limitation.
    a.host.statuses[a.run['run_id']] = {'lifecycle': 'interrupted', 'final_report_exists': False,
        'resume_gate_denial': {'reason': {'family': 'resume_checkpoint', 'denial': 'integrity_failure'}}}
    result['integrity_stop'] = a.request('status', run_id=a.run['run_id'])[1]
    result['retry_denied'] = a.request('retry', run_id=a.run['run_id'], request_id='denied-retry')[1]
    a.host.statuses[a.run['run_id']] = {'lifecycle': 'resumable', 'final_report_exists': False}
    result['resumable_status'] = a.request('status', run_id=a.run['run_id'])[1]
    result['retry'] = a.request('retry', run_id=a.run['run_id'], request_id='fixture-retry')[1]
finally:
    a.doCleanups()
q = QuestionTests()
q.setUp()
q.fsync.side_effect = lambda fd: None
try:
    q.prepare()
    result['planning_status'] = q.request('status', run_id=q.run['run_id'])[1]
    result['questions'] = q.request('questions', run_id=q.run['run_id'])[1]
    result['answer_request'] = {'command': 'answer', 'run_id': q.run['run_id'], 'request_id': 'fixture-answer',
        'question_id': result['questions']['result']['questions'][0]['question_id'], 'answer': q.answer_data}
    result['answer'] = q.request(**result['answer_request'])[1]
finally:
    q.doCleanups()
b = ServiceTests()
b.setUp()
b.fsync.side_effect = lambda fd: None
try:
    snapshot = SESSION.ISSUES.snapshot(json.dumps(document()).encode(), 'example/project', 43)
    with patch.object(SESSION.ISSUES, 'lookup', return_value=snapshot):
        result['issue_status'] = b.request('start', request_id='fixture-issue', issue={'owner':'Example', 'repo':'Project', 'number':43})[1]
finally:
    b.doCleanups()
# Project the pinned producer's envelope vocabulary onto the renamed protocol.
# Keep opaque identifiers and captured evidence digests intact.
projected = (
    json.dumps(result, indent=2)
    .replace('"maco":', '"mars":')
    .replace('"maco_observed_at":', '"mars_observed_at":')
    .replace('"unit": "maco-workbench-', '"unit": "mars-workbench-')
    .replace('"native_maco_gates_no_acceptance_inferred"', '"native_mars_gates_no_acceptance_inferred"')
    .replace("with a MACO resumable finalization checkpoint", "with a MARS resumable finalization checkpoint")
    .replace("MACO will author a plan", "MARS will author a plan")
)
output.write_text(projected + '\n')

workspace.cleanup()
