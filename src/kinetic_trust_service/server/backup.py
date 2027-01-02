"""What ``ktp-admin`` does for copies of the programs, and for the way back."""

import json
import time
from datetime import timedelta
from functools import partial
from importlib import import_module
from pathlib import Path
from shlex import quote
from urllib.parse import urlencode

from .common.asking import ask_program, ask_status, current_declaration
from .common.certificates import Identity, describe_authority, read_authority
from .common.command import Mistake, ask_passphrase, printable, type_passphrase
from .common.copies import create_recovery_key, make_copy, read_copy, read_recovery_key
from .common.records import RECORD_TYPES, read_time, write_time
from .common.restoring import restore
from .common.sealed import load_secret
from .common.witness import (
    NEWEST_RECORD,
    ROUTINE_TYPES,
    describe_change,
    name_change,
)

__all__ = ["add_backup_commands"]

_PAGE = "/v1/restored"
_CHAIN = "/v1/flight-recorder/chain"
_RECORDS = "/v1/flight-recorder/records"
_APPS = {"oracle": "oracle", "pep": "enforcement", "recorder": "recorder"}
_WAITING = "SELECT count(*) FROM outbox"
_NEWEST_LINE = "SELECT max(position) FROM chain"
# A record can get its time a little before it is stored, and a copy its own a little
# after the last change in it.
_EARLIER = 120_000
# This much later than now is no copy whose clock was right.
_LONGEST_LEAD = 60_000
_KEYS = {
    "oracle": (
        "trust-proof",
        "readiness-decision",
        "execution-decision",
        "act-attestation",
    ),
    "pep": ("decision-geometry",),
}


# Earlier than each time in a record.
_ALWAYS = ""


def _now():
    return time.time_ns() // 10**6


def _app(kind):
    """Return the module of a program, which knows its tables."""
    return import_module(f".{_APPS[kind]}.app", __package__)


def _key(options):
    passphrase = ask_passphrase(options, "New recovery passphrase", twice=True)
    create_recovery_key(options.key, options.public, passphrase)
    print(f"Created {options.key} and {options.public}.")
    print(
        "Only the first one, with its passphrase, opens a copy. Keep both of them, but "
        "neither on this computer nor beside the copies. A copy needs only the second."
    )


def _make(options):
    authority = read_authority(options.zone / "authority.pem")
    zone, _ = describe_authority(authority)
    secret = options.program / "secret"
    identity = Identity(
        zone=zone,
        certificate=options.program / "tls.pem",
        key=options.program / "tls.key",
        secret=load_secret(secret, partial(ask_passphrase, options, "Passphrase")),
        authority=authority,
        revoked=options.zone / "revoked.pem",
    )
    kind = identity.caller().kind
    records = kind == "recorder"
    made = make_copy(
        *(options.program, options.to),
        key=options.key,
        identity=identity,
        newest=_NEWEST_LINE if records else NEWEST_RECORD,
        waiting=None if records else _WAITING,
        up_to_date=getattr(_app(kind), "UP_TO_DATE", None),
        days=options.days,
    )
    print(f"Created {made.path} with {made.size} bytes.")
    print(f"It shows {made.program} as it was at {write_time(made.at)}.")


def _read(options):
    authority = read_authority(options.zone / "authority.pem")
    return read_copy(
        options.copy,
        zone=describe_authority(authority)[0],
        authority=authority,
        revoked=options.zone / "revoked.pem",
    )


def _check(options):
    copy = _read(options)
    print(f"{copy.program} made this copy at {write_time(copy.at)}. Nothing in it has")
    print(f"changed since. Its newest record has the number {copy.number}.")
    if not _warn_of_time(copy):
        age = timedelta(milliseconds=max(0, _now() - copy.at))
        print(f"It is {age.days} days old.")
    print("Only the recovery key can open it.")


def _warn_of_time(copy):
    """Say if a copy is from the future. Return whether it is."""
    if copy.at <= _now() + _LONGEST_LEAD:
        return False
    print(
        f"Look at this: {write_time(copy.at)} is later than now. The clock was wrong "
        "then, or it is now. So nobody knows how old the copy is."
    )
    return True


def _restore(options):
    # Only this one needs the packages of the server.
    from .common.program import create_directory

    declaration = current_declaration(options.zone)
    if declaration is None:
        raise Mistake("the zone has no declaration yet")
    copy = _read(options)
    kind = copy.program.partition(":")[0]
    app = _app(kind)
    private = read_recovery_key(
        options.key, ask_passphrase(options, "Recovery passphrase")
    )
    passphrase = None
    if options.with_passphrase:
        passphrase = type_passphrase("New passphrase of the program", twice=True)
    owner = restore(
        *(copy, private, options.to),
        prepare=partial(create_directory, passphrase=passphrase),
        zone_directory=options.zone,
        zone=declaration.zone,
        name=options.name,
        # A copy knows only what was before it. This one could have run since then.
        taken=[each["name"] for each in declaration.programs(kind)],
        replay_domain=declaration.body["replay_domain"],
        upgrades=app.UPGRADES,
        outbox=kind != "recorder",
        alone=getattr(app, "ALONE", None),
        losses=getattr(app, "FORGET", ()),
        witness=options.witness,
    )
    print(f"Created {owner} from {copy.program} as it was at {write_time(copy.at)}.")
    _warn_of_time(copy)
    if kind == "oracle" and declaration.standby is not None:
        print(
            "Look at this: the zone declares two Oracles. If the other one is in charge,"
        )
        print(
            "it has everything. Then make an empty one instead of this, with ktp-oracle"
        )
        print("create, because this one knows less and cannot follow.")
    if passphrase is None:
        print("It starts without a passphrase, also if the former one had one.")
    print("Now, in this order:")
    print(f"- Revoke the certificate of {copy.program}, so that it never comes back:")
    zone, former = quote(str(options.zone)), quote(str(options.to / "former.pem"))
    print(f"  ktp-admin certificate revoke {zone} {former}")
    print("  If it got a newer one after this copy, revoke that as well.")
    print(f"- Give {options.to / 'tls.csr'} to the operator of the zone.")
    print(f"  The certificate belongs into {options.to / 'tls.pem'}.")
    what = f"the name {options.name}"
    if kind == "pep":
        what += " and a higher replay_domain"
    print(f"- Declare {what}, and start every program again.")
    print("- Enter again what was taken away since the copy. This shows what it was:")
    print(f"  ktp-admin restored show {zone} --as YOUR-DIRECTORY {kind}")
    if kind == "recorder":
        print("- Replace the signing keys of the Oracle and of the enforcement point.")
        print(
            "  The chain can have lost the record that shows one of them, or when one"
        )
        print("  was revoked:")
        for program, purposes in _KEYS.items():
            for purpose in purposes:
                print(
                    f"  ktp-admin key rotate {zone} --as YOUR-DIRECTORY {program} "
                    f"{purpose}"
                )
    print("- Say that this is done, with: ktp-admin restored confirm. Until then, the")
    print("  program does no work for anybody else.")


def _find_receipt(recorder, receipts):
    """Return the number of the newest record of a copy in the chain, or None if the chain
    does not have it."""
    for receipt in receipts:
        position, record_hash = receipt["chain_position"], receipt["record_hash"]
        page = ask_program(recorder, "GET", f"{_CHAIN}?cursor={position - 1}")
        there = {
            (line["sequence_number"], line["record_hash"]) for line in page["lines"]
        }
        if (position, record_hash) in there:
            return position
    return None


def _since(copy):
    """Return the filter for all that can be later than a copy, by its time."""
    at = read_time(copy["copied_at"])
    if at > _now() + _LONGEST_LEAD:
        # The clock was wrong then. It says nothing.
        return "&after=0"
    return f"&start={write_time(at - _EARLIER)}"


def _pages(recorder, kind, since):
    """Return what the Flight Recorder has of one type of record, page after page."""
    cursor = ""
    while cursor is not None:
        query = f"?record_type={kind}{since}{cursor}"
        yield (page := ask_program(recorder, "GET", _RECORDS + query))
        cursor = page["cursor"] and f"&cursor={page['cursor']}"


def _look_up(recorder, since, senders, later):
    """Return the changes that programs recorded, if ``senders`` says so of their name
    and the time, and how many records of theirs have lost their content. Nothing counts
    that is in ``later``, and everything else is there afterwards."""
    changes, deleted, seen = [], 0, set()
    for kind in RECORD_TYPES:
        if kind in ROUTINE_TYPES:
            continue
        for page in _pages(recorder, kind, since):
            for entry in page["records"]:
                if (number := entry["sequence_number"]) in later:
                    continue
                seen.add(number)
                change = name_change(number, entry["record"])
                if change is not None and senders(entry["sender"], change["at"]):
                    changes.append(change)
        counts = page["deleted_records"].items()
        deleted += sum(count for sender, count in counts if senders(sender))
    later |= seen
    return changes, deleted


def _look_who_has_it(recorder, since, digest, program, later):
    """Return whose changes after this copy the ``program`` has, and since when. Those are
    its own, and those of each one from which it has got everything since then. If the
    operator has given the charge to another one, whatever that one had, it is what that
    one has. What is in ``later`` was after its time."""
    events = [
        (entry["record"]["timestamp"], entry["sender"], entry["record"]["content"])
        for page in _pages(recorder, "system_event", since)
        for entry in page["records"]
        if entry["sequence_number"] not in later
    ]
    found, seen = {}, set()
    # Each program sends its own records, so they come in any order.
    for at, sender, content in sorted(events, key=lambda each: each[0]):
        event = content.get("event")
        if event == "program_started" and digest in [
            copy["copy"] for copy in content.get("restored") or ()
        ]:
            # Only one in charge says that. If it has not got the charge from the others,
            # it came from the copy itself. Its name is a new one, so all that anybody did
            # with that is its own. If it had the charge before, it can be that it has not
            # heard yet that it was given away.
            if sender not in seen:
                found, seen = {sender: _ALWAYS}, set()
        elif event == "oracle_in_charge" and found:
            name = content["in_charge"]
            if content.get("loses"):
                # What it has of the time before that, nobody knows.
                found = {}
            elif content["former"] is None:
                # It has what it did itself, and what those had that were asked then.
                known = name, *content.get("compared_with", ())
                found = {each: found[each] for each in known if each in found}
            found.setdefault(name, at)
        seen |= found.keys()
    return found if program in seen else {program: _ALWAYS}


def _look_further(options, found):
    """Return what the Flight Recorder knows of the time since the copies, and say
    whether that is all that it ever got."""
    recorder = type(options)(**{**vars(options), "program": "recorder"})
    other = ask_program(recorder, "GET", _PAGE)["restored"]
    known, doubts, later, program = [], {}, set(), found["names"][-1]
    # Each record is after some of the copies. The newest of these says whether it is
    # missing, because what was missing before that one was so in this one, too.
    for copy in found["copies"][::-1]:
        # Whoever else had a name of this kind came back from an older copy, and was lost
        # before this one could know of it.
        others = set(found["names"]) - {copy["from"], program}

        position = _find_receipt(recorder, copy["receipts"])
        since = _since(copy) if position is None else f"&after={position}"
        holders = _look_who_has_it(recorder, since, copy["copy"], program, later)

        def is_former(sender, at=None, others=others, holders=holders, program=program):
            if not sender.startswith(f"{options.program}:") or sender in others:
                return False
            if at is None:
                return sender != program
            return not (sender in holders and at >= holders[sender])

        changes, deleted = _look_up(recorder, since, is_former, later)
        known += changes
        program = copy["from"]
        if deleted:
            what = "1 record" if deleted == 1 else f"{deleted} records"
            doubts["deleted"] = (
                f"The Flight Recorder has deleted {what} from after the copy, because the "
                "time to keep them was over. So more can be missing than it knows."
            )
        # A gap that was over before the copy hides nothing.
        if other and (position or 0) <= (last := other["copies"][-1])["newest_record"]:
            doubts["gap"] = (
                f"The Flight Recorder was restored, too, from {last['copied_at']}. So "
                "more can be missing than it knows."
            )
        if position is None:
            doubts["place"] = (
                "The Flight Recorder does not have the newest record in the copy. So "
                "some of these can be there, and more can be missing than it knows."
            )
    for line in doubts.values():
        print(line)
    if not doubts:
        print("The Flight Recorder names all that it got after the copy.")
    return known


def _describe_loss(copy, program):
    """Print what is known of one way back."""
    print(f"This was {copy['from']} until {copy['copied_at']}.")
    lost = copy["records_lost"]
    if lost is not None:
        what = "record" if lost == 1 else "records"
        most = "up to " * copy["or_fewer"]
        print(
            f"The copy misses {most}{lost} {what}, by the witness of the former program."
            if lost
            # It could have been behind.
            else "The witness of the former program knows of nothing after the copy."
        )
        if copy["forgotten"]:
            print(
                "It does not name the oldest changes, and some of them can be missing, too."
            )
    elif program == "recorder":
        print(
            "Nobody knows what is missing. Place again each hold that you have placed "
            "since then."
        )
    else:
        print("No witness was there.")


def _show(options):
    found = page = ask_program(options, "GET", _PAGE)["restored"]
    if found is None:
        print("This program was never restored.")
        return
    missing = found["missing"]
    while page["more"]:
        page = ask_program(options, "GET", f"{_PAGE}?after={len(missing)}")["restored"]
        missing += page["missing"]
    for copy in found["copies"]:
        _describe_loss(copy, options.program)
    if found["confirmed_at"] is not None:
        print(f"Everything is entered again since {found['confirmed_at']}.")
    # Nobody else knows what a Flight Recorder did itself.
    if options.program != "recorder":
        try:
            missing = [*_look_further(options, found), *missing]
        except Mistake as error:
            print(
                f"The Flight Recorder does not say what it knows: {printable(str(error))}. "
                "So more can be missing."
            )
    left = {change["record_id"]: change for change in missing}
    for name in found["handed_over"]:
        left.pop(name, None)
    for change in sorted(left.values(), key=lambda change: change["at"]):
        print(printable(describe_change(change)))
    if not left:
        # What the former program had not told anybody is lost without a trace.
        print("  Nobody knows of anything that was taken away.")
    if found["confirmed_at"] is None:
        print("The program does nothing until you say that all this is entered again.")


def _show_record(options):
    query = urlencode({"record_id": options.record})
    found = ask_program(options, "GET", f"{_RECORDS}?{query}")["records"]
    if not found:
        raise Mistake("there is no such record, or its content was deleted")
    # This writes everything that a screen would obey as a number.
    print(json.dumps(found[0], indent=2))


def _confirm(options):
    ask_program(options, "POST", f"{_PAGE}/confirm", {"reason": options.reason})
    # Something else can keep it from working, for example a clock that is not trusted.
    problems = ask_status(options)["problems"]
    if not problems:
        print("Confirmed. The program works again.")
        return
    print("Confirmed. The program does not work yet:")
    for problem in problems:
        print(printable(f"  {problem}"))


def add_backup_commands(subject, command, asking):
    """Add them with the functions that ``ktp-admin`` has for that."""
    where = subject("backup", "Encrypted copies of the programs")
    found = command(where, "key", _key, "Make the key that opens all copies")
    found.add_argument("key", type=Path, help="the new private key")
    found.add_argument("public", type=Path, help="the new public key")

    def reads(found):
        found.add_argument("--zone", type=Path, required=True, help="its directory")
        return found

    found = reads(
        command(where, "make", _make, "Copy a program. It can run in the meantime")
    )
    found.add_argument("program", type=Path, help="the program's directory")
    found.add_argument("--key", type=Path, required=True, help="the public key")
    found.add_argument("--to", type=Path, required=True, help="where the copies are")
    found.add_argument(
        "--days", type=int, help="delete the copies of this program that are older"
    )
    found = reads(command(where, "check", _check, "Look whether a copy is still whole"))
    found.add_argument("copy", type=Path)
    found = reads(command(where, "restore", _restore, "Make a new program from a copy"))
    found.add_argument("copy", type=Path)
    found.add_argument("--key", type=Path, required=True, help="the private key")
    found.add_argument("--to", type=Path, required=True, help="the new directory")
    found.add_argument("--name", required=True, help="the new name of the program")
    found.add_argument(
        "--witness", type=Path, help="the second place of the former program"
    )
    found.add_argument(
        "--with-passphrase",
        action="store_true",
        help="protect the secret of the new program with a passphrase of its own",
    )

    where = subject("restored", "A program that came back from a copy")

    def of_program(name, run, text):
        found = asking(where, name, run, text)
        found.add_argument("program", choices=sorted(_APPS))
        return found

    of_program("show", _show, "Show what is missing in it")
    found = of_program("confirm", _confirm, "Say that all of it is entered again")
    found.add_argument("--reason", required=True, help="what you have looked at")

    where = subject("record", "What the Flight Recorder has")
    found = asking(where, "show", _show_record, "Show all of one record")
    found.set_defaults(program="recorder")
    found.add_argument("record", help="its name, as other commands show it")
