"""Capture operator v1 envelopes from the immutable producer's controlled Host.

Run with the read-only parent Git repository as the only argument. All producer
sources are read with git show SHA:path. No real native services, agents, accounts
or network are used. Keep the older sessions fixtures for compatibility coverage.
"""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

SHA = "e1110ca4b3c59f5027d0bb85bafa38b4746bed06"
if len(sys.argv) != 2:
    raise SystemExit("Supply the read-only producer Git repository")
with tempfile.TemporaryDirectory(prefix="operator-v1-fixtures-") as directory:
    root = Path(directory)
    for relative in (
        "scripts/workbench-session.py", "scripts/tests/test_workbench_session.py",
        "scripts/tests/test_workbench_actions.py", "scripts/tests/test_workbench_questions.py",
        "scripts/tests/test_workbench_issues.py", "scripts/tests/test_workbench_operator_evidence.py",
    ):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(subprocess.check_output([
            "git", "-C", sys.argv[1], "show", f"{SHA}:{relative}",
        ]))
    for package in ("scripts", "scripts/tests"):
        (root / package / "__init__.py").touch()
    sys.path.insert(0, str(root))
    from scripts.tests.test_workbench_operator_evidence import OperatorTests, ScopedIntakeTests, evidence, denial
    from scripts.tests.test_workbench_session import Host, SESSION

    result = {"producer_commit": SHA}
    t = OperatorTests()
    t.setUp()
    t.fsync.side_effect = lambda fd: None
    try:
        status = t.live()
        result["live"] = t.request("status", run_id=status["run_id"])[1]
        target = result["live"]["result"]["correction_target"]
        result["correction_request"] = dict(command="correction", run_id=status["run_id"],
            assignment_id="worker-1", request_id="correct", text="Fix scope", target=target)
        result["delivered"] = t.correct(target)[1]
        t.evidence.append(dict(t.evidence[0], event="ack", outcome="acknowledged", steered=True))
        result["acknowledged"] = t.correct(target)[1]
        result["refreshed"] = t.request("status", run_id=status["run_id"])[1]
        result["stale"] = t.correct(target, request_id="stale-request", text="Different correction")[1]
        t.agents[0]["role"] = "auditor"
        result["ineligible"] = t.request("status", run_id=status["run_id"])[1]
        t.host.statuses[status["run_id"]] = {
            "lifecycle": "interrupted", "final_report_exists": False,
            "resume_gate_denial": denial(status["run_id"]), "operator_evidence": evidence(),
        }
        t.host.units[t.run["unit"]].update(ActiveState="failed", SubState="failed")
        result["denied"] = t.request("status", run_id=status["run_id"])[1]
        native = t.host.statuses[status["run_id"]]
        native["operator_evidence"]["independent_review"] = [
            dict(assignment_id="worker-1", auditor_id="worker-1-review-auditor-lens-0",
                 qualified=True, status="succeeded", outcome="reject", rejection_kind="implementation_defect"),
            dict(assignment_id="worker-1", auditor_id="worker-1-review-auditor-lens-1",
                 qualified=True, status="succeeded", outcome="accept", rejection_kind=None),
            dict(assignment_id="worker-1", auditor_id="_legacy-auditor",
                 qualified=False, status="succeeded", outcome=None, rejection_kind=None),
        ]
        native["operator_evidence"]["truncated"] = True
        result["reviews"] = t.request("status", run_id=status["run_id"])[1]
        # The maximum descriptive ID boundary differs from dispatch identifiers.
        bounded = copy.deepcopy(native["operator_evidence"])
        bounded["progress"] = {"source": "authenticated_final_report", "assignments": [
            dict(assignment_id="w" + str(i) + "a" * (488 - len(str(i))),
                 checkpoint_state=None, report_status="succeeded") for i in range(64)]}
        bounded["independent_review"] = [dict(assignment_id=r["assignment_id"],
            auditor_id=r["assignment_id"] + "-review-auditor-lens-" + str(i), qualified=False,
            status="succeeded", outcome=None, rejection_kind=None)
            for i, r in enumerate(bounded["progress"]["assignments"])]
        native["operator_evidence"] = bounded
        result["bounded"] = t.request("status", run_id=status["run_id"])[1]
        result["saved"] = t.request("list", limit=1)[1]
        assert len(t.calls("steer", "submit")) == 1
        assert result["delivered"]["result"]["steered"] is False
        assert result["acknowledged"]["result"]["steered"] is True
        assert result["stale"]["error"]["code"] == "stale_correction_target"
    finally:
        t.doCleanups()
    q = ScopedIntakeTests()
    q.setUp()
    q.fsync.side_effect = lambda fd: None
    try:
        q.scoped_fixture()
        original = q.host.respond
        def respond(argv):
            if argv[0] == SESSION.SYSTEMD_RUN and "--scope" not in argv:
                return Host.respond(q.host, argv)
            return original(argv)
        q.host.respond = respond
        result["scoped_request"] = dict(command="start", request_id="scoped", issue={"owner": "Example", "repo": "Project", "number": 43}, scope=q.scope)
        code, result["scoped_start"] = q.submit_issue()
        assert code == 0, result["scoped_start"]
        assert q.planner_goal_bytes[-1] == q.task.encode()
    finally:
        q.doCleanups()
    # Project the pinned envelope vocabulary without changing opaque evidence.
    projected = (
        json.dumps(result, indent=2)
        .replace('"maco":', '"mars":')
        .replace('"maco_observed_at":', '"mars_observed_at":')
        .replace('"unit": "maco-workbench-', '"unit": "mars-workbench-')
    )
    Path(__file__).with_suffix(".json").write_text(projected + "\n")
