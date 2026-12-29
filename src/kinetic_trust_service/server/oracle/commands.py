"""What ``ktp-admin`` can tell the Oracle, and what an assessor does with an order."""

import base64
import hashlib
import json
import time
from datetime import timedelta
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from kinetic_trust_library.v3.api import HARD_ENTRIES, KTPError

from ..common.asking import ask_program, day
from ..common.command import Mistake, ask_passphrase
from ..common.documents import moment, read_object
from ..common.files import read_private, read_public, write_private, write_public
from ..common.records import read_time
from ..common.sealed import seal, unseal
from .agents import draft
from .assessor import check_order, sign_order
from .soul import CONSTRAINTS

__all__ = ["add_commands"]

_KEY = "assessor-key"
_YEAR = timedelta(days=365)


def _ask(options, method, path, body=None):
    options.program = "oracle"
    return ask_program(options, method, path, body)


def _read(path):
    try:
        return read_object(read_public(path))
    except ValueError as error:
        raise Mistake(f"{path}: {error}") from None


def _print(value):
    print(json.dumps(value, indent=2))


def _plain(value):
    """Return a text without anything that a screen would obey or that looks alike."""
    return json.dumps(value)[1:-1] if type(value) is str else json.dumps(value)


def _print_request(request):
    """Print what an agent can send. Characters beyond ASCII appear as numbers."""
    print(f"  request: {_plain(request['method'])} {_plain(request['path'])}")
    declared = request["parameter_range"]
    if declared is None:
        print(f"  parameters: {json.dumps(request['parameters'])}")
        return
    print(f"  any parameters inside of: {json.dumps(declared)}")
    texts = [r for r in declared["parameters"].values() if r["kind"] == "text"]
    # " -." looks like three characters, and "A-Z" could be more than 26 letters.
    for entry in sorted({e for r in texts for e in r["characters"] if len(e) == 3}):
        first, last = ord(entry[0]), ord(entry[2])
        print(
            f"    {json.dumps(entry)} means {last - first + 1} characters, "
            f"U+{first:04X} to U+{last:04X}"
        )


def _agent_draft(options):
    try:
        _print(draft(options.agent))
    except KTPError:
        raise Mistake(
            f"{options.agent}: an agent has a name such as "
            "agent:guarantor:7gen:optimized:a1b2c3d4"
        ) from None


def _agent_register(options):
    found = _ask(options, "POST", "/v1/agents", _read(options.file))
    standing = found["initial_e_base"]
    if standing is None:
        said = "with no standing, because a breach of its lineage is open"
    else:
        said = f"with a standing of {standing}"
    print(f"Registered {found['agent_id']} {said}.")


def _agent_list(options):
    agents = _ask(options, "GET", "/v1/agents")["agents"]
    if not agents:
        print("There is no agent.")
    for agent in agents:
        metadata = agent["metadata"]
        print(f"{agent['agent_id']}  {metadata['name']}  {metadata['owner']}")


def _agent_show(options):
    _print(_ask(options, "GET", f"/v1/agents/{options.agent}"))


def _agent_change(options):
    _ask(options, "PATCH", f"/v1/agents/{options.agent}", _read(options.file))
    print(f"Changed {options.agent}.")


def _agent_remove(options):
    _ask(options, "DELETE", f"/v1/agents/{options.agent}")
    print(f"Removed {options.agent}. Its certificate still has to be revoked.")


def _sensor_list(options):
    for feed in _ask(options, "GET", "/v1/sensors")["feeds"]:
        state = "is silent" if feed["silent"] else "reports"
        last = feed["observed_at"] or "never"
        print(f"{feed['feed']}  {feed['sensor']}  {state}, last {last}")


def _soul_answer(options):
    constraint = {
        name: value
        for name, value in (
            ("constraint_type", options.type),
            ("authority", options.authority),
        )
        if value is not None
    }
    body = {
        "framework": options.framework,
        "operation": options.operation,
        "state": options.state,
        # The last day is a whole one.
        "until": day(options.until, "23:59:59.999"),
        "reason": options.reason,
        "constraint": constraint if constraint or options.state == "veto" else None,
    }
    _ask(options, "POST", "/v1/soul", body)
    print(f"Entered: {options.state}, until {body['until']}.")


def _soul_list(options):
    found = _ask(options, "GET", "/v1/soul")
    for answer in found["answers"]:
        print(f"{answer['framework']} about {answer['operation']}")
        print(f"  {answer['state']}, until {answer['until']}: {answer['reason']}")
    for question in found["missing"]:
        print(
            f"{question['framework']} has not answered about {question['operation']}. "
            "Until then nobody can do this."
        )
        _print_request(question["request"])


def _breach_enter(options):
    body = {
        "agent_id": options.agent,
        "entry_class": options.entry_class,
        "breached_at": options.at,
        "affected": options.affected,
        "reason": options.reason,
    }
    name = _ask(options, "POST", "/v1/breaches", body)["breach_id"]
    print(f"Entered {name}. As long as it is open, it stops the whole zone.")


def _breach_list(options):
    breaches = _ask(options, "GET", "/v1/breaches")["breaches"]
    if not breaches:
        print("There is no open breach.")
    for breach in breaches:
        print(f"{breach['breach_id']}  {breach['agent_id']}")
        print(f"  {breach['entry_class']}, {breach['breached_at']}: {breach['reason']}")


def _breach_withdraw(options):
    body = {"breach_id": options.breach, "reason": options.reason}
    _ask(options, "POST", "/v1/breaches/withdraw", body)
    print(f"Withdrew {options.breach}.")


def _assessment_key(options):
    """Make a key where the assessor works. The operator needs only what is printed."""
    passphrase = ask_passphrase(options, "New passphrase for this key", twice=True)
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    kid = f"{options.assessor}-{hashlib.sha256(public).hexdigest()[:16]}"
    private = {"kid": kid, "key": base64.b64encode(key.private_bytes_raw()).decode()}
    write_private(options.file, seal(rfc8785.dumps(private), passphrase, purpose=_KEY))
    now = int(time.time())
    entry = {
        "assessor": options.assessor,
        "alg": "EdDSA",
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode(),
        "not_before": moment(now),
        "not_after": moment(now + int(_YEAR.total_seconds())),
    }
    print("The operator adds this to rules.assessors in the declaration:")
    _print({kid: entry})


def _assessment_order(options):
    body = {
        "agent_id": options.agent,
        "operation": options.operation,
        "assessor": options.assessor,
    }
    order = _ask(options, "POST", "/v1/assessments", body)
    write_public(options.out, json.dumps(order, indent=2).encode())
    checks = ", ".join(order["required_checks"])
    print(f"Created {options.out} for {options.assessor}. To check: {checks}.")


def _assessment_sign(options):
    order = _read(options.order)
    check_order(order)
    # Before the passphrase, so that nobody signs what they have not seen.
    print(f"The test for {_plain(order['operation_id'])}, passed by:")
    for name, value in order["subject"].items():
        print(f"  {_plain(name)}: {_plain(value)}")
    _print_request(order["tested"])
    checks = {}
    for name, at, evidence in options.check:
        if name in checks:
            raise Mistake(f"the check {name} is there twice")
        try:
            seconds = read_time(at) // 1000
        except ValueError as error:
            raise Mistake(f"{name}: {error}") from None
        digest = hashlib.sha256(read_public(Path(evidence))).hexdigest()
        checks[name] = seconds, f"sha256:{digest}"
    passphrase = ask_passphrase(options, "Passphrase of this key")
    held = read_object(unseal(read_private(options.key), passphrase, purpose=_KEY))
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(held["key"]))
    signed = sign_order(order, checks, key=key, kid=held["kid"], now=int(time.time()))
    write_public(options.out, json.dumps(signed, indent=2).encode())
    print(f"Signed. {options.out} is for the operator.")


def _assessment_enter(options):
    found = _ask(options, "POST", "/v1/assessments/enter", _read(options.file))
    print(f"{found['agent_id']} is ready for {found['operation']}")
    print(f"until {found['until']}.")


def _assessment_list(options):
    found = _ask(options, "GET", "/v1/assessments")["assessments"]
    if not found:
        print("There is no test and no order.")
    for test in found:
        if test["counts"]:
            state = f"counts until {test['until']}"
        else:
            state = "has no test that counts"
        if test["ordered"]:
            state += ", and a test is ordered"
        print(f"{test['agent_id']} {test['operation']}  {state}")


def _assessment_suspend(options):
    body = {
        "agent_id": options.agent,
        "operation": options.operation,
        "reason": options.reason,
    }
    _ask(options, "POST", "/v1/assessments/suspend", body)
    print(f"{options.agent} is not ready for {options.operation} any more.")


def _add_agents(subject, command, asking):
    agent = subject("agent", "The agents of the zone")
    found = command(
        agent, "draft", _agent_draft, "Print what to say about an agent, to be edited"
    )
    found.add_argument("agent", help="its KTP identifier")
    found = asking(agent, "register", _agent_register, "Tell the Oracle about an agent")
    found.add_argument("file", type=Path, help="the edited draft")
    asking(agent, "list", _agent_list, "Show all agents")
    found = asking(agent, "show", _agent_show, "Show everything about one")
    found.add_argument("agent")
    found = asking(
        agent,
        "change",
        _agent_change,
        "Replace what a file names. Other software ends the agent's readiness tests",
    )
    found.add_argument("agent")
    found.add_argument("file", type=Path)
    found = asking(agent, "remove", _agent_remove, "Forget an agent")
    found.add_argument("agent")
    sensor = subject("sensor", "The sensors that the rules name")
    asking(sensor, "list", _sensor_list, "Show who reports and who is silent")


def _add_answers(subject, asking):
    soul = subject("soul", "What the sovereignty frameworks say")
    found = asking(
        soul,
        "answer",
        _soul_answer,
        "Enter the answer of a framework about one declared action",
    )
    found.add_argument("framework")
    found.add_argument("operation", help="the name of the action in the rules")
    found.add_argument("state", choices=("clear", "veto"))
    found.add_argument("--until", required=True, help="the last day, at most in 31")
    found.add_argument("--reason", required=True, help="who answered, and how")
    found.add_argument("--type", choices=CONSTRAINTS, help="the kind of a veto")
    found.add_argument("--authority", help="the URI of who has the right to a veto")
    asking(soul, "list", _soul_list, "Show the answers that count, and the missing")


def _add_breaches(subject, asking):
    breach = subject("breach", "Breaches of the rules by an agent")
    found = asking(breach, "enter", _breach_enter, "Enter one. It stops the whole zone")
    found.add_argument("agent")
    found.add_argument("entry_class", choices=sorted(HARD_ENTRIES))
    found.add_argument("--at", required=True, help="when, such as 2027-01-15T08:00:00Z")
    found.add_argument(
        "--affected",
        action="append",
        required=True,
        help="who has to agree to a repair; can be repeated",
    )
    found.add_argument("--reason", required=True, help="what happened")
    asking(breach, "list", _breach_list, "Show the open ones")
    found = asking(
        breach, "withdraw", _breach_withdraw, "Take one back that never happened"
    )
    found.add_argument("breach", help="its name, as the list shows it")
    found.add_argument("--reason", required=True)


def _add_assessments(subject, command, asking):
    test = subject("assessment", "Readiness tests of an agent for one action")
    found = command(
        test,
        "key",
        _assessment_key,
        "Make the key of an assessor. Only the assessor should do this",
    )
    found.add_argument("file", type=Path, help="the new key file")
    found.add_argument("--assessor", required=True, help="the name in the rules")
    found = asking(test, "order", _assessment_order, "Order a test")
    found.add_argument("agent")
    found.add_argument("operation", help="the name of the action in the rules")
    found.add_argument("--assessor", required=True)
    found.add_argument("--out", type=Path, required=True, help="for the assessor")
    found = command(
        test,
        "sign",
        _assessment_sign,
        "Sign that a test was passed. Only the assessor can do this",
    )
    found.add_argument("order", type=Path)
    found.add_argument("--key", type=Path, required=True)
    found.add_argument(
        "--check",
        nargs=3,
        action="append",
        required=True,
        metavar=("NAME", "TIME", "FILE"),
        help="a check, when it was done, and a file that shows its result",
    )
    found.add_argument("--out", type=Path, required=True, help="for the operator")
    found = asking(test, "enter", _assessment_enter, "Give the Oracle a signed test")
    found.add_argument("file", type=Path)
    asking(test, "list", _assessment_list, "Show tests and orders")
    found = asking(test, "suspend", _assessment_suspend, "Stop trusting one at once")
    found.add_argument("agent")
    found.add_argument("operation")
    found.add_argument("--reason", required=True)


def add_commands(subject, command, asking):
    """Add them with the functions that ``ktp-admin`` has for that."""
    _add_agents(subject, command, asking)
    _add_answers(subject, asking)
    _add_breaches(subject, asking)
    _add_assessments(subject, command, asking)
