"""What ``ktp-admin`` can tell the Oracle, and what an assessor does with an order."""

import hashlib
import json
import time
from pathlib import Path

from kinetic_trust_library.v3.api import HARD_ENTRIES, KTPError

from ..common.asking import ask_program, day
from ..common.command import Mistake, ask_passphrase, plain, read_file
from ..common.files import check_new, read_public, write_public
from ..common.records import read_time
from ..common.signing_key import create_signing_key, open_signing_key
from .agents import draft
from .assessor import check_order, sign_order
from .attestation_commands import add_attestation_commands
from .contest_commands import add_contest_commands
from .restriction_commands import add_restriction_commands
from .soul import CONSTRAINTS

__all__ = ["add_commands"]

_KEY = "assessor-key"
# What the list of breaches says about somebody who was affected.
_ANSWERS = {
    None: "has not answered",
    "harm": "said which harm remains",
    "decline": "does not take part",
}


def _ask(options, method, path, body=None):
    options.program = "oracle"
    return ask_program(options, method, path, body)


def _print(value):
    print(json.dumps(value, indent=2))


def _print_request(request):
    """Print what an agent can send. Characters beyond ASCII appear as numbers."""
    print(f"  request: {plain(request['method'])} {plain(request['path'])}")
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
    if (parts := request["parts"]) is not None:
        most = declared["parameters"]["part"]["maximum"]
        print(
            f"  a report can come in up to {most} parts, each a request of its own, with "
            f"up to {parts['longest_pause_seconds']} seconds between two"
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
    found = _ask(options, "POST", "/v1/agents", read_file(options.file))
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
        print(
            f"{plain(agent['agent_id'])}  {plain(metadata['name'])}  "
            f"{plain(metadata['owner'])}"
        )


def _agent_show(options):
    _print(_ask(options, "GET", f"/v1/agents/{options.agent}"))


def _agent_change(options):
    _ask(options, "PATCH", f"/v1/agents/{options.agent}", read_file(options.file))
    print(f"Changed {options.agent}.")


def _agent_remove(options):
    _ask(options, "DELETE", f"/v1/agents/{options.agent}")
    print(f"Removed {options.agent}. Its certificate still has to be revoked.")


def _agent_acts(options):
    found = _ask(options, "GET", f"/v1/agents/{options.agent}/acts")
    told, seen = found["told"], found["observed"]
    print(
        f"{options.agent} has {found['resilience']} points of resilience.\n"
        f"  {told['transactions']} actions, as the operator said. "
        f"{told['acts']} of them were under stress.\n"
        f"  {seen['transactions']} actions here since then. "
        f"{seen['acts']} of them were under stress."
    )
    for act in found["latest"]:
        if act["friction"] is None:
            said = "without stress"
        else:
            said = (
                f"under {act['friction_category']} stress (R {act['friction']}), "
                f"risk {act['action_risk']}"
            )
        if act["corrected_at"] is not None:
            said += f". Taken back on {act['corrected_at']}"
        elif not act["counts"]:
            said += ". Waits for the Flight Recorder"
        print(f"{act['decided_at']}  {plain(act['decision_id'])}  {said}")


def _agent_correct(options):
    body = {"decision_id": options.decision, "reason": options.reason}
    found = _ask(options, "POST", "/v1/acts/correct", body)
    print(
        f"Took back {options.decision} of {found['agent_id']}. The records of it stay."
    )


def _sensor_list(options):
    for feed in _ask(options, "GET", "/v1/sensors")["feeds"]:
        name, counts = feed["feed"], feed["counts_now"]
        state = "is silent" if feed["silent"] else "reports"
        last = feed["observed_at"] or "never"
        # Without a backup, this is clear.
        other = f"  {counts} counts" if counts not in (None, name) else ""
        print(f"{name}  {feed['sensor']}  {state}, last {last}{other}")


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
        print(
            f"  {answer['state']}, until {answer['until']}: {plain(answer['reason'])}"
        )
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
    print(
        f"Entered {name}. As long as it is open, it stops every agent of this lineage. "
        "It stops the whole zone if that has not repaired any lately."
    )


def _print_repair(breach):
    """Print how far the repair of a breach is, and what it waits for."""
    if breach["anchor"] is None:
        print("  the Flight Recorder has not confirmed it yet")
    if breach["without_key"]:
        print(f"  no key counts now for: {', '.join(breach['without_key'])}")
    repair, seeker = breach["repair"], breach["terminator"]
    if repair is None:
        print("  no repair is ordered")
        return
    print(
        f"  {repair['order_id']}, verified by {repair['verifier']}, ordered at "
        f"{repair['issued_at']}"
    )
    if repair["verified"]:
        print("  verified, and closed when the Flight Recorder has the record")
        return
    if repair["seek"] is None:
        print(f"  {seeker} has not asked for it")
    elif repair["acknowledged"]:
        print(f"  {seeker} took part")
    elif repair["absent"]:
        print(f"  {seeker} did not take part until {repair['seek']}")
    else:
        print(f"  {seeker} will take part until {repair['seek']}")
    for person, answer in repair["answers"].items():
        agents = ", ".join(repair["declined_for"].get(person, ()))
        more = f". For {agents} that is another breach, if the route was followed"
        print(f"  {person} {_ANSWERS[answer]}{more if agents else ''}")


def _print_account(account):
    """Print what breaches mean for the whole zone. KTP-REPAIR asks for it."""
    if account is None:
        print("Library refuses the account of this zone. The status says more.")
        return
    print(f"The zone is in this tier of KTP-REPAIR: {account['tier']}.")
    print(
        f"The zone has {account['open']} to repair. Change in one window: "
        f"{account['change_of_open']:+}. Its capacity: {account['capacity']}."
    )
    index = "unknown" if account["index"] is None else account["index"]
    print(
        f"  breach index {index}, excess {account['excess']}, pressure on every agent "
        f"{account['pressure']}, reproduction {account['reproduction']}"
    )


def _breach_list(options):
    found = _ask(options, "GET", "/v1/breaches")
    _print_account(found["account"])
    if all(breach["closed"] for breach in found["breaches"]):
        print("There is no open breach.")
    for breach in found["breaches"]:
        closed = breach["closed"]
        if closed and not options.all:
            continue
        rules = "the rules of " if breach["rule"] else ""
        print(f"{breach['breach_id']}  {rules}{breach['agent_id']}")
        # Who took part, and what happened, is forgotten after a while.
        reason = plain(breach["reason"] or "forgotten")
        print(f"  {breach['entry_class']}, {breach['breached_at']}: {reason}")
        if closed is None:
            _print_repair(breach)
            continue
        if breach["rule"]:
            print(f"  closed at {closed['at']}, by other rules")
            continue
        print(
            f"  closed at {closed['at']}: the standing is at most {closed['ceiling']}. "
            "Only a readiness test from after that counts"
        )


def _breach_withdraw(options):
    body = {"breach_id": options.breach, "reason": options.reason}
    _ask(options, "POST", "/v1/breaches/withdraw", body)
    print(f"Withdrew {options.breach}.")


def _breach_key(options):
    body = {"breach_id": options.breach, "key": read_file(options.file)}
    party = _ask(options, "POST", "/v1/breaches/key", body)["party"]
    print(f"Entered the key of {party}, for this breach only.")


def _breach_order(options):
    # Before anything ends that cannot be brought back.
    check_new(options.out)
    body = {
        "breach_id": options.breach,
        "verifier": options.verifier,
        "replace": options.replace,
        "amendment": options.amendment,
    }
    order = _ask(options, "POST", "/v1/breaches/order", body)
    write_public(options.out, json.dumps(order, indent=2).encode())
    people = ", ".join((order["seeker"], *order["affected"], order["verifier"]))
    print(f"Created {options.out}. Send it to: {people}.")


def _breach_statement(options):
    body = read_file(options.file)
    found = _ask(options, "POST", "/v1/breaches/statement", body)
    print(f"Entered: {found['kind']}, by {found['person']}.")
    if found["kind"] == "verify":
        print(
            "The breach closes when the Flight Recorder has this. An agent that "
            "committed it then needs a new readiness test for each action."
        )
    for name in found["new_breaches"]:
        print(f"Not to take part is another breach: {name}")


def _breach_review(options):
    check_new(options.out)
    body = {"breach_id": options.breach}
    review = _ask(options, "POST", "/v1/breaches/review", body)
    write_public(options.out, json.dumps(review, indent=2).encode())
    print(f"Created {options.out}. Send it to: {review['order']['verifier']}.")


def _assessment_key(options):
    """Make a key where the assessor works. The operator needs only what is printed."""
    passphrase = ask_passphrase(options, "New passphrase for this key", twice=True)
    name = options.assessor
    kid, public = create_signing_key(
        options.file, passphrase, purpose=_KEY, holder=name, prefix=name
    )
    print("The operator adds this to rules.assessors in the declaration:")
    _print({kid: {"assessor": name, **public}})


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
    order = read_file(options.order)
    check_order(order)
    # Before the passphrase, so that nobody signs what they have not seen.
    print(f"The test for {plain(order['operation_id'])}, passed by:")
    for name, value in order["subject"].items():
        print(f"  {plain(name)}: {plain(value)}")
    _print_request(order["tested"])
    print(
        f"  irreversibility: {json.dumps(order['tested']['irreversibility'])} "
        "(0 is easy to undo, 1 cannot be undone)"
    )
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
    key, kid, _ = open_signing_key(options.key, passphrase, purpose=_KEY)
    signed = sign_order(order, checks, key=key, kid=kid, now=int(time.time()))
    write_public(options.out, json.dumps(signed, indent=2).encode())
    print(f"Signed. {options.out} is for the operator.")


def _assessment_enter(options):
    found = _ask(options, "POST", "/v1/assessments/enter", read_file(options.file))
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
    found = asking(agent, "acts", _agent_acts, "Show what one has done, and earned")
    found.add_argument("agent")
    found = asking(
        agent, "correct", _agent_correct, "Take back an act that was none, for good"
    )
    found.add_argument("decision", help="its decision, as the list of acts shows it")
    found.add_argument("--reason", required=True, help="how you know that")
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
    found = asking(breach, "enter", _breach_enter, "Enter one. It stops its lineage")
    found.add_argument("agent")
    found.add_argument("entry_class", choices=sorted(HARD_ENTRIES))
    found.add_argument("--at", required=True, help="when, such as 2027-01-15T08:00:00Z")
    found.add_argument(
        "--affected",
        action="append",
        required=True,
        help="who has to agree to a repair; can be repeated",
    )
    found.add_argument(
        "--reason", required=True, help="what happened, for the agent as well"
    )
    found = asking(breach, "list", _breach_list, "Show the open ones, and the zone")
    found.add_argument("--all", action="store_true", help="the closed ones as well")
    found = asking(
        breach, "withdraw", _breach_withdraw, "Take one back that never happened"
    )
    found.add_argument("breach", help="its name, as the list shows it")
    found.add_argument("--reason", required=True)
    found = asking(
        breach, "key", _breach_key, "Enter the public key of somebody who was affected"
    )
    found.add_argument("breach")
    found.add_argument("file", type=Path, help="what ktp-repair key made for you")
    found = asking(
        breach,
        "order",
        _breach_order,
        "Begin a repair, or write the order for it again",
    )
    found.add_argument("breach")
    found.add_argument("--verifier", required=True, help="who will check the repair")
    found.add_argument(
        "--replace",
        action="store_true",
        help="end the order that there is, with all statements about it",
    )
    found.add_argument(
        "--amendment",
        metavar="TEXT",
        help="what has changed in the rules, if those are what is broken",
    )
    found.add_argument("--out", type=Path, required=True, help="for all who take part")
    found = asking(
        breach, "statement", _breach_statement, "Enter what somebody signed about it"
    )
    found.add_argument("file", type=Path)
    found = asking(
        breach,
        "review",
        _breach_review,
        "Write down for the verifier what everybody signed",
    )
    found.add_argument("breach")
    found.add_argument("--out", type=Path, required=True, help="for the verifier")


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
    add_attestation_commands(subject, asking)
    add_contest_commands(subject, asking)
    add_restriction_commands(subject, asking)
