"""Two databases that hold the same, although each belongs to another program."""

import random
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common import mirror
from kinetic_trust_service.server.common.mirror import (
    MIRROR_TABLES,
    UP_TO_DATE,
    Following,
    MirrorRefused,
    Rows,
    apply,
    are_lines,
    clear,
    count_missing,
    digest_of_change,
    digest_of_parts,
    everything,
    go_on,
    lead,
    leave,
    lines_of,
    note_up_to_date,
    pack,
    position,
    unpack,
)
from kinetic_trust_service.server.common.outbox import OUTBOX_TABLES
from kinetic_trust_service.server.common.refusal import Refusal
from kinetic_trust_service.server.common.store import Store

OWN = frozenset({"private", "receipts", "unnamed", "witness", "owner", "floors"})
TABLES = (
    "CREATE TABLE notes (number INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT UNIQUE)",
    "CREATE TABLE people (name TEXT PRIMARY KEY, share REAL, raw BLOB)",
    """CREATE TABLE pairs (a TEXT, b INTEGER, c TEXT, PRIMARY KEY (b, a)) WITHOUT ROWID""",
    "CREATE TABLE parents (id TEXT PRIMARY KEY, value INTEGER)",
    """CREATE TABLE children (
        number INTEGER PRIMARY KEY,
        parent TEXT NOT NULL REFERENCES parents (id) ON DELETE CASCADE
    )""",
    "CREATE TABLE counter (value INTEGER NOT NULL)",
    "INSERT INTO counter VALUES (0)",
    *(
        f"""CREATE TRIGGER parents_{verb} AFTER {verb} ON parents
            BEGIN UPDATE counter SET value = value + 1; END"""
        for verb in ("INSERT", "UPDATE", "DELETE")
    ),
    "CREATE TABLE private (number INTEGER PRIMARY KEY AUTOINCREMENT, secret TEXT)",
)
UPGRADES = (OUTBOX_TABLES, TABLES, MIRROR_TABLES)
SHARED = ("children", "counter", "notes", "outbox", "pairs", "parents", "people")


class MirrorCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.first, self.second = self.open("one"), self.open("two")
        self.rows = Rows(self.first._db, OWN)

    def open(self, name):
        path = self.home / name
        Store.create(path, owner=name, upgrades=UPGRADES)
        store = Store(path, owner=name, upgrades=UPGRADES)
        self.addCleanup(store.close)
        return store

    def do(self, *statements, send=True):
        """Do this in one transaction, and in the second database as well."""
        with self.first.write() as db:
            for statement in statements:
                query, *values = (statement,) if type(statement) is str else statement
                db.execute(query, values)
            found = self.rows.take()
        if send:
            self.send(found)
        return found

    def send(self, changes):
        with self.second.write(follow=False) as db:
            apply(db, OWN, unpack(pack(changes)))

    def dump(self, store):
        found = {}
        with store.read() as db:
            for table in SHARED:
                order = {"pairs": "a, b", "people": "name", "parents": "id"}
                query = f"SELECT * FROM {table} ORDER BY {order.get(table, 1)}"
                if table == "outbox" and store is self.second:
                    query = query.replace("outbox", "waiting")
                found[table] = [
                    [(type(value), value) for value in row] for row in db.execute(query)
                ]
            query = "SELECT * FROM sqlite_sequence WHERE name = 'notes'"
            found["sequence"] = db.execute(query).fetchall()
        return found

    def assertSame(self):
        self.assertEqual(self.dump(self.first), self.dump(self.second))


class Changes(MirrorCase):
    def test_each_kind_of_change(self):
        for statement in (
            "INSERT INTO notes (text) VALUES ('one'), ('two'), ('three')",
            "UPDATE notes SET text = text || '!' WHERE number > 1",
            "DELETE FROM notes WHERE number = 3",
            "INSERT INTO pairs VALUES ('a', 1, 'x'), ('a', 2, 'y')",
            "UPDATE pairs SET c = 'z' WHERE b = 2",
            "DELETE FROM pairs WHERE b = 1",
            "INSERT INTO outbox (at, raw) VALUES (1, x'00ff')",
            "UPDATE counter SET value = 100",
        ):
            with self.subTest(statement):
                self.assertTrue(self.do(statement))
                self.assertSame()

    def test_every_value_stays_what_it_is(self):
        values = (0.1 + 0.2, 1.0, 5e-324, -0.0, None, 2**60)
        for number, value in enumerate(values):
            query = "INSERT INTO people VALUES (?, ?, ?)"
            raw = bytes(range(256)) if number % 2 else "Zoë\u2028\x00"
            self.do((query, f"person {number}", value, raw))
        self.do(("INSERT INTO pairs VALUES (?, ?, ?)", "big", 2**62 + 1, None))
        self.assertSame()

    def test_a_key_that_changes(self):
        self.do("INSERT INTO people VALUES ('a', 1, NULL), ('b', 2, NULL)")
        self.do("UPDATE people SET name = 'c' WHERE name = 'a'")
        self.do("INSERT INTO pairs VALUES ('a', 1, 'x')")
        self.do("UPDATE pairs SET b = 7, c = 'y'")
        self.assertSame()

    def test_two_rows_that_exchange_what_is_unique(self):
        self.do("INSERT INTO notes (text) VALUES ('a'), ('b')")
        self.do(
            "UPDATE notes SET text = '-' WHERE number = 1",
            "UPDATE notes SET text = 'a' WHERE number = 2",
            "UPDATE notes SET text = 'b' WHERE number = 1",
        )
        self.assertSame()

    def test_a_row_that_takes_the_place_of_another(self):
        """SQLite tells nobody of the row that goes for this."""
        self.do("INSERT INTO notes (text) VALUES ('a'), ('b')")
        self.do("INSERT OR REPLACE INTO notes (number, text) VALUES (9, 'a')")
        self.assertSame()
        self.do("INSERT INTO notes (text) VALUES ('c') ON CONFLICT DO NOTHING")
        self.do(
            """INSERT INTO people VALUES ('a', 1, NULL)
               ON CONFLICT (name) DO UPDATE SET share = 2"""
        )
        self.assertSame()

    def test_what_follows_from_a_change(self):
        """Rows that go with their parent, and what a trigger does, are sent as well.
        The other side would do it once more."""
        self.do("INSERT INTO parents VALUES ('a', 1), ('b', 2)")
        self.do("INSERT INTO children VALUES (1, 'a'), (2, 'a'), (3, 'b')")
        self.assertSame()
        self.do("UPDATE parents SET value = 3 WHERE id = 'a'")
        self.assertSame()
        self.do("DELETE FROM parents WHERE id = 'a'")
        self.assertSame()
        with self.second.read() as db:
            self.assertEqual(
                db.execute("SELECT * FROM children").fetchall(), [(3, "b")]
            )

    def test_a_number_is_never_used_twice(self):
        """Also if the row with it was never there for anybody else."""
        self.do("INSERT INTO notes (text) VALUES ('a')", "DELETE FROM notes")
        self.assertSame()
        with self.second.write() as db:
            db.execute("INSERT INTO notes (text) VALUES ('b')")
            self.assertEqual(db.execute("SELECT number FROM notes").fetchall(), [(2,)])

    def test_what_belongs_to_one_program(self):
        self.assertEqual(self.do("INSERT INTO private (secret) VALUES ('x')"), [])
        for table, *_ in self.do("INSERT INTO notes (text) VALUES ('x')"):
            self.assertIn(table, ("notes", "sqlite_sequence"))
        with self.second.read() as db:
            query = "SELECT count(*) FROM sqlite_sequence WHERE name = 'private'"
            self.assertEqual(db.execute(query).fetchone(), (0,))
        self.first.raise_floor("clock", 5)
        self.assertEqual(self.rows.take(), [])
        self.assertEqual(self.second.floor("clock"), (0, ""))

    def test_nothing_is_left_of_what_did_not_happen(self):
        with self.assertRaises(ZeroDivisionError), self.first.write() as db:
            db.execute("INSERT INTO notes (text) VALUES ('a')")
            raise ZeroDivisionError
        self.rows.forget()
        found = self.do("INSERT INTO people VALUES ('a', 1, NULL)")
        self.assertEqual([change[0] for change in found], ["people"])

    def test_nobody_sees_how_the_rows_are_taken(self):
        """Nothing of that is in the file."""
        self.do("INSERT INTO notes (text) VALUES ('a')")
        with self.first.read() as db:
            for table in SHARED:
                self.assertFalse(self.first.is_altered(db, table))

    def test_many_changes_at_random(self):
        """Whatever a transaction does, both have the same after it."""
        chance = random.Random(7)
        names = "abcdefgh"
        kinds = (
            lambda n: ("INSERT OR IGNORE INTO parents VALUES (?, ?)", n, 1),
            lambda n: ("UPDATE parents SET value = value + 1 WHERE id = ?", n),
            lambda n: ("UPDATE OR IGNORE parents SET id = 'q' WHERE id = ?", n),
            lambda n: ("DELETE FROM parents WHERE id = ?", n),
            lambda n: ("INSERT INTO children (parent) SELECT id FROM parents",),
            lambda n: ("INSERT OR REPLACE INTO notes (text) VALUES (?)", n),
            lambda n: ("UPDATE OR REPLACE notes SET text = ? WHERE number % 3 = 0", n),
            lambda n: ("DELETE FROM notes WHERE number % 5 = 1",),
            lambda n: ("INSERT OR REPLACE INTO pairs VALUES (?, 1, ?)", n, n),
            lambda n: ("UPDATE OR REPLACE pairs SET a = ? WHERE a > 'd'", n),
            lambda n: ("INSERT INTO outbox (at, raw) VALUES (1, ?)", n.encode()),
            lambda n: ("DELETE FROM outbox WHERE number % 4 = 0",),
        )
        for _ in range(400):
            picked = chance.choices(kinds, k=chance.randint(1, 5))
            self.do(*(kind(chance.choice(names)) for kind in picked))
            self.assertSame()


class Everything(MirrorCase):
    def fill(self, size=200):
        with self.second.write(follow=False) as db:
            clear(db, OWN)
        parts = 0
        with self.first.read() as db:
            for changes in everything(db, OWN, size=size):
                self.send(changes)
                parts += 1
        return parts

    def test_a_second_place_that_had_something_else(self):
        self.do("INSERT INTO parents VALUES ('a', 1)", send=False)
        self.do("INSERT INTO children VALUES (1, 'a')", send=False)
        for number in range(50):
            query = "INSERT INTO notes (text) VALUES (?)"
            self.do((query, f"note {number}"), send=False)
        self.do("DELETE FROM notes WHERE number > 40", send=False)
        self.do("INSERT INTO outbox (at, raw) VALUES (1, x'01')", send=False)
        with self.second.write() as db:
            db.execute("INSERT INTO parents VALUES ('z', 1)")
            db.execute("INSERT INTO children VALUES (1, 'z'), (2, 'z')")
            db.execute("INSERT INTO notes (number, text) VALUES (70, 'note 1')")
            db.execute("INSERT INTO waiting VALUES (9, 1, x'02')")
            db.execute("INSERT INTO private VALUES (5, 'its own')")
        self.assertGreater(self.fill(), 5)
        self.assertSame()
        self.assertEqual(self.fill(size=10**6), 1)
        with self.second.read() as db:
            query = "SELECT * FROM private"
            self.assertEqual(db.execute(query).fetchall(), [(5, "its own")])

    def test_nothing_to_send(self):
        with self.second.write() as db:
            db.execute("INSERT INTO notes (text) VALUES ('a')")
        self.fill()
        self.assertSame()

    def test_one_row_that_is_larger_than_a_part(self):
        self.do(("INSERT INTO people VALUES ('a', 1, ?)", b"x" * 1000), send=False)
        self.fill(size=100)
        self.assertSame()


class WithoutKeys(MirrorCase):
    def test_only_where_somebody_asks_for_it(self):
        """In every other transaction, a child needs its parent and goes with it."""
        orphan = "INSERT INTO children VALUES (1, 'nobody')"
        with self.second.write(follow=False) as db:
            db.execute(orphan)
            db.execute("DELETE FROM children")
        with self.assertRaises(sqlite3.IntegrityError), self.second.write() as db:
            db.execute(orphan)


class Refusing(MirrorCase):
    def test_changes_that_nobody_sends(self):
        for changes in (
            [["private", [1], [1, "x"]]],
            [["owner", None, ["two"]]],
            [["nothing", [1], [1]]],
            [["waiting", [1], [1, 1, "x"]]],
            [["notes", [1], [1]]],
            [["notes", [1], [1, "a", "b"]]],
            [["notes", [1, 2], [1, "a"]]],
            [["notes", None, [1, "a"]]],
            [["notes", [2], [1, "a"]]],
            [["notes", [1, 2], None]],
            [["notes", [], None]],
            [["pairs", ["a"], None]],
            [["counter", [1], [1]]],
            [["pairs", [2**70, "a"], ["a", 2**70, "c"]]],
            [["notes"]],
            ["notes"],
            [{"a": 1}],
            [5],
            [None],
            [["notes", "1", [1, "a"]]],
            [["people", ["a"], "abc"]],
            [["people", ["a"], []]],
            [["parents", ["a"], "a"]],
            [["parents", ["a"], ["a"]]],
            [["sqlite_sequence", ["owner"], ["owner", 5]]],
            [["sqlite_sequence", ["private"], ["private", 5]]],
            [["sqlite_sequence", ["outbox"], ["outbox", 5]]],
            [["sqlite_sequence", ["notes"], ["people", 5]]],
            [["sqlite_sequence", ["notes"], None]],
        ):
            with self.subTest(changes=changes), self.assertRaises(MirrorRefused):
                self.send(changes)
        for text in (
            '[{"base64": "YQ==!"}]',
            '[{"base64": 5}]',
            '[{"base64": null}]',
            "",
            "{}",
            "5",
            "[",
            '[["notes", [1], [1, {"x": 1}]]]',
            None,
        ):
            with self.subTest(text=text), self.assertRaises(MirrorRefused):
                unpack(text)

    def test_a_table_without_a_key_with_two_rows(self):
        """Nobody could say which of them has changed."""
        with self.assertRaisesRegex(MirrorRefused, "counter"):
            self.do("INSERT INTO counter VALUES (5)")


class Comparing(unittest.TestCase):
    def test_how_many_changes_one_of_them_misses(self):
        both = [["a", 3], ["b", 5]]
        for lines, others, missing in (
            (both, both, 0),
            (both, both[:1], 0),
            (both[:1], both, 5),
            ([], both, None),
            (both, [], 0),
            ([], [], 0),
            (both, [["b", 9]], 4),
            (both, [["b", 4]], 0),
            # Both have gone on from the same place.
            ([*both, ["c", 2]], [*both, ["d", 1], ["e", 3]], 4),
            ([["a", 3], ["c", 2]], both, 5),
            ([["a", 1], ["c", 2]], both, 7),
            ([["x", 3]], both, None),
        ):
            with self.subTest(lines=lines, others=others):
                self.assertEqual(count_missing(lines, others), missing)

    def test_what_could_be_histories(self):
        for good in ([], [["a", 0], ["b", 2**52]]):
            self.assertTrue(are_lines(good))
        for wrong in (
            ["a"],
            [["a"]],
            [[1, "a"]],
            [["a", True]],
            [["a", -1]],
            [("a", 1)],
        ):
            with self.subTest(wrong=wrong):
                self.assertFalse(are_lines([["a", 0], *wrong]))


class TakingOver(MirrorCase):
    def test_what_was_waiting(self):
        """Whoever takes over sends it, after what it had to say itself."""
        noted = []
        self.do("INSERT INTO outbox (at, raw) VALUES (1, x'7b7d'), (2, x'5b5d')")
        Following(self.second, OWN).fill(0, "[]")
        with self.second.write() as db:
            db.execute("INSERT INTO outbox (at, raw) VALUES (3, x'03')")
            lead(db, history="first", note=lambda db, *what: noted.append(what))
            # Doing it again changes nothing.
            before = position(db)
            lead(db, history="first", note=None)
            self.assertEqual(position(db), before)
        self.assertEqual(noted, [(2, {}), (3, [])])
        with self.second.read() as db:
            query = "SELECT raw FROM outbox ORDER BY number"
            found = [raw for (raw,) in db.execute(query)]
            self.assertEqual(found, [b"\x03", b"{}", b"[]"])
            now = position(db)
            # Nobody else has the same, so nobody else can go on from here by chance.
            self.assertRegex(now.pop("digest"), "^[0-9a-f]{32}$")
            about = {"history": "first", "number": 0, "sure": 1, "former": []}
            expected = {"place": "first", "version": len(UPGRADES), **about}
            self.assertEqual(now, expected)
            for table in ("waiting", "filling"):
                query = f"SELECT count(*) FROM {table}"
                self.assertEqual(db.execute(query).fetchone(), (0,))

    def test_what_this_one_still_sends_itself(self):
        """It was in charge before. The other one has got its records then, and has given
        them back with everything else."""
        noted = []
        self.do("INSERT INTO outbox (at, raw) VALUES (1, x'7b7d'), (2, x'5b5d')")
        with self.second.write() as db:
            db.execute("INSERT INTO outbox (at, raw) VALUES (1, x'7b7d')")
            lead(db, history="first", note=lambda db, *what: noted.append(what))
            query = "SELECT raw FROM outbox ORDER BY number"
            found = [raw for (raw,) in db.execute(query)]
        self.assertEqual((found, noted), ([b"{}", b"[]"], [(2, [])]))

    def test_nobody_follows_any_more(self):
        """Then nobody counts, so whoever follows later has to get everything."""
        with self.first.write() as db:
            lead(db, history="first", note=None)
            before = position(db)["history"]
            lead(db, history="new", note=None)
            self.assertNotEqual(position(db)["history"], before)

    def test_without_a_standby(self):
        """Nobody counts the changes, so a standby that comes later needs everything. But
        each start is no history of its own."""
        with self.first.write() as db:
            found = []
            for counts in (False, False, True, True, False):
                lead(db, history="first", note=None, counts=counts)
                found.append(position(db)["history"])
        one, two, three, four, five = found
        self.assertEqual((one, three), (two, four))
        self.assertEqual(len({one, three, five}), 3)

    def test_the_former_histories(self):
        """They show that a database goes on from one that somebody knows."""
        names = [f"h{number}" for number in range(130)]
        with self.first.write() as db:
            lead(db, history="first", note=None)
            (first,) = lines_of(position(db))
            for name in names[:2]:
                for number in range(1, 4):
                    go_on(db, self.change_of(name, number, wait=number != 2))
            self.assertEqual(position(db)["former"], [first, ["h0", 2]])
            self.assertEqual(lines_of(position(db)), [first, ["h0", 2], ["h1", 2]])
            for name in names[2:]:
                go_on(db, self.change_of(name, 1))
            expected = [[name, 1] for name in names[-101:-1]]
            self.assertEqual(position(db)["former"], expected)
            # The operator has said that this one is right as it is.
            lead(db, history="new", note=None)
            self.assertEqual(position(db)["former"], [])
            go_on(db, self.change_of("h", 1))
            leave(db, 0)
            expected = {"place": "none", "history": "", "number": 0, "sure": 0}
            expected |= {"digest": "", "version": 0, "former": []}
            self.assertEqual(position(db), expected)

    @staticmethod
    def change_of(history, number, wait=True):
        about = {"before": "", "wait": wait, "changes": "[]"}
        return {"history": history, "number": number, **about}

    def test_a_history_without_anything_sure(self):
        """A loss of power can take it away, and nobody was told that it was done. So
        nobody hears of it."""
        with self.first.write() as db:
            lead(db, history="first", note=None)
            before = lines_of(position(db))
            go_on(db, self.change_of("one", 1, wait=False))
            self.assertEqual(position(db)["history"], "one")
            self.assertEqual(lines_of(position(db)), before)
            go_on(db, self.change_of("two", 1, wait=False))
            self.assertEqual(position(db)["former"], before)
            go_on(db, self.change_of("two", 2))
            self.assertEqual(lines_of(position(db)), [*before, ["two", 1]])

    def test_what_nobody_has_counted(self):
        """One that goes on from there has a lot of changes that others miss."""
        with self.first.write() as db:
            lead(db, history="first", note=None)
            before = lines_of(position(db))
            lead(db, history="first", note=None, counts=False)
            alone = lines_of(position(db))
            lead(db, history="first", note=None)
            after = lines_of(position(db))
        self.assertEqual(alone[:-1], before)
        self.assertEqual(after, alone)
        self.assertGreater(count_missing(before, alone), 2**50)
        self.assertGreater(count_missing(before, after), 2**50)
        self.assertEqual(count_missing(after, alone), 0)

    def test_other_tables_begin_another_history(self):
        """An upgrade has changed rows, and nobody was told of it."""
        with self.first.write() as db:
            lead(db, history="first", note=None)
            before = position(db)
            lead(db, history="first", note=None)
            self.assertEqual(position(db), before)
            db.execute(f"PRAGMA user_version = {len(UPGRADES) + 1}")
            lead(db, history="first", note=None)
            found = position(db)
        self.assertNotEqual(found["history"], before["history"])
        self.assertEqual(found["version"], len(UPGRADES) + 1)


class UpToDate(MirrorCase):
    """Until when one of two programs had everything."""

    def known(self):
        """Return that time, and for how many seconds nobody else can take over then."""
        with self.second.read() as db:
            return db.execute(UP_TO_DATE).fetchone()

    def test_a_standby(self):
        self.assertEqual(self.known(), (None, 0))
        note_up_to_date(self.second, 0)
        self.assertEqual(self.known(), (0, 0))
        Following(self.second, OWN).begin()
        self.assertEqual(self.known(), (0, 0))
        note_up_to_date(self.second, 50)
        self.assertEqual(self.known(), (50, 0))

    def test_the_one_in_charge(self):
        """After a word from the referee, nobody takes over by itself for a while."""
        note_up_to_date(self.second, 0)
        with self.second.write() as db:
            lead(db, history="one", note=None)
        # It has just begun.
        self.assertEqual(self.known(), (None, 30))
        note_up_to_date(self.second, 50)
        self.assertEqual(self.known(), (50, 30))
        # Without another one it misses nothing.
        with self.second.write() as db:
            lead(db, history="one", note=None, counts=False)
        self.assertIsNone(self.known()[0])
        Following(self.second, OWN).begin()
        self.assertEqual(self.known(), (50, 0))

    def test_it_is_not_stored_each_time(self):
        """Somebody asks every second. A clock that was wrong can also go back."""
        Following(self.second, OWN).begin()
        found = []
        for at in (0, 50, 59, 60, 69, 51, 50):
            note_up_to_date(self.second, at)
            found.append(self.known()[0])
        self.assertEqual(found, [0, 50, 50, 60, 60, 60, 50])

    def test_whether_another_one_could_be_in_charge(self):
        """That is always so for a standby, also if it never had anything."""
        for at in (0, 50):
            Following(self.second, OWN).begin()
            note_up_to_date(self.second, at)
            with self.second.write() as db:
                self.assertIs(leave(db, 50_000), True)
                self.assertIs(leave(db, 50_000), False)

    def test_it_belongs_to_one_of_them(self):
        note_up_to_date(self.first, 50)
        self.assertEqual(self.rows.take(), [])
        with self.first.write() as db:
            leave(db, 0)
        Following(self.first, OWN).begin()
        with self.first.read() as db:
            self.assertEqual(db.execute(UP_TO_DATE).fetchone(), (0, 0))


class Standing(MirrorCase):
    """What a standby does with what the one in charge sends."""

    def setUp(self):
        super().setUp()
        self.following = Following(self.second, OWN)
        self.following.begin()
        self.fill()

    TWO = {"former": [], "history": "two", "number": 9, "sure": 8, "digest": "d9"}

    def fill(self, **more):
        self.do("INSERT OR IGNORE INTO people VALUES ('dana', 0.5, NULL)", send=False)
        with self.first.read() as db:
            parts = [pack(part) for part in everything(db, OWN, size=1)]
        now = self.following.state()["digest"]
        for number, text in enumerate(parts):
            self.following.fill(number, text)
        self.last = {"former": [["zero", 3]], "history": "one", "number": 5, "sure": 4}
        self.last |= {"digest": "d5", **more}
        self.filled = {
            "content": digest_of_parts(parts),
            "instead_of": now,
            **self.last,
        }
        self.following.filled(**self.filled)

    def complete(self, *parts, **more):
        """Say that these were all parts."""
        now = self.following.state()["digest"]
        about = {"content": digest_of_parts(parts), "instead_of": now}
        self.following.filled(**{**about, **self.TWO, **more})

    def change(self, statement="UPDATE people SET share = share + 1", **more):
        """Return the next change of the one in charge, or the first one of another
        ``history``."""
        last = self.last
        change = {
            "history": last["history"],
            "number": last["number"] + 1,
            "before": last["digest"],
            "wait": True,
            "changes": pack(self.do(statement, send=False)),
            **more,
        }
        self.last = {**last, "number": change["number"]}
        self.last["digest"] = digest_of_change(change)
        self.last["sure"] = last["sure"] + change["wait"]
        if (history := change["history"]) != last["history"]:
            former = [*last["former"], [last["history"], last["sure"]]]
            sure = int(change["wait"])
            self.last |= {"former": former, "history": history, "sure": sure}
        return change

    def assertPosition(self, place="second", **expected):
        about = {"place": place, "version": len(UPGRADES), "busy": False}
        self.assertEqual(self.following.state(), {**expected, **about})

    def refuses(self, change):
        before = self.dump(self.second)
        with self.assertRaises(Refusal) as caught:
            self.following.take(change)
        self.assertEqual(
            (caught.exception.status, self.dump(self.second)), (409, before)
        )

    def test_everything_and_then_one_after_the_other(self):
        self.assertSame()
        self.assertPosition(**self.last)
        for _ in range(3):
            self.following.take(self.change())
            self.assertSame()
            self.assertPosition(**self.last)

    def test_the_one_in_charge_begins_another_history(self):
        """That happens at each of its starts. So this one knows from what it goes on."""
        for number, wait in enumerate((True, False, True)):
            self.following.take(self.change(history=f"h{number}", number=1, wait=wait))
            self.following.take(self.change())
            self.assertPosition(**self.last)
            self.assertSame()
        before = self.last
        for wrong in ({"number": 2}, {"number": before["number"] + 1}, {"number": 0}):
            with self.subTest(wrong=wrong):
                self.refuses(self.change(**{"history": "another", **wrong}))
                self.last = before

    def test_the_same_change_twice(self):
        """The answer was lost, so it comes again. But only the last one can."""
        first = self.change()
        self.following.take(first)
        self.following.take(first)
        self.assertSame()
        second = self.change()
        self.following.take(second)
        self.refuses(first)
        self.assertPosition(**self.last)

    def test_what_does_not_go_on_from_here(self):
        before = self.last
        good = self.change()
        for wrong in (
            {"history": "another"},
            {"number": good["number"] + 1},
            {"number": good["number"] - 1},
            {"before": "another"},
        ):
            with self.subTest(wrong=wrong):
                self.refuses({**good, **wrong})
        self.assertPosition(**before)
        self.following.take(good)
        # Another one with the same number is not the same.
        self.refuses({**good, "changes": "[]"})

    def test_changes_that_do_not_fit(self):
        before = self.last
        for text in ("[", '[["people", ["x"], ["x"]]]', '[["private", null, ["x"]]]'):
            with self.subTest(text=text), self.assertRaises(MirrorRefused):
                self.following.take({**self.change(), "changes": text})
            self.last = before
        self.assertPosition(**before)

    def test_the_one_in_charge_does_not_wait_for_the_disk(self):
        """Then this one does not either."""
        settings = []
        for wait in (True, False):
            with patch.object(self.second, "write", wraps=self.second.write) as write:
                self.following.take(self.change(wait=wait))
            settings.append(write.call_args.kwargs)
        self.assertEqual([each["wait"] for each in settings], [True, False])

    def test_it_always_has_one_whole_moment(self):
        before, last = self.dump(self.second), self.last
        self.do("DELETE FROM people", send=False)
        strange = pack([["people", ["x"], ["x", 1.0, None]]])
        self.following.fill(0, strange)
        self.following.fill(1, "[]")
        self.assertEqual(self.dump(self.second), before)
        self.assertPosition(**last)
        # The first part ends what was not completed, and none can be missing.
        self.following.fill(0, "[]")
        for parts in ((), ("[]", "[]")):
            with self.subTest(parts=parts), self.assertRaises(Refusal):
                self.complete(*parts)
        self.following.fill(2, "[]")
        with self.assertRaises(Refusal):
            self.complete("[]", "[]", "[]")
        self.assertPosition(**last)
        # A part of another time can come in between.
        self.following.fill(1, strange)
        with self.assertRaises(Refusal):
            self.complete("[]", "[]", "[]")
        self.following.fill(1, "[]")
        self.complete("[]", "[]", "[]")
        self.assertPosition(**self.TWO)
        with self.second.read() as db:
            query = "SELECT count(*) FROM people"
            self.assertEqual(db.execute(query).fetchone(), (0,))
            query = "SELECT count(*) FROM filling"
            self.assertEqual(db.execute(query).fetchone(), (0,))

    def test_everything_from_before(self):
        """All of it comes again, late. This must not set anything back."""
        self.following.take(self.change())
        before, last = self.dump(self.second), self.last
        with self.first.read() as db:
            parts = [pack(part) for part in everything(db, OWN, size=1)]
        for number, text in enumerate(parts):
            self.following.fill(number, text)
        content = digest_of_parts(parts)
        with self.assertRaises(Refusal) as caught:
            self.following.filled(**{**self.filled, "content": content})
        self.assertEqual(caught.exception.code, "NOT_IN_STEP")
        self.assertEqual(self.dump(self.second), before)
        self.assertPosition(**last)

    def test_that_it_is_at_work(self):
        """Everything can take longer than the other one waits for an answer."""
        seen = []

        def look(*arguments):
            seen.append(self.following.state()["busy"])
            raise ZeroDivisionError

        self.following.fill(0, "[]")
        with patch.object(mirror, "clear", look), self.assertRaises(ZeroDivisionError):
            self.complete("[]")
        self.assertEqual(seen, [True])
        self.assertPosition(**self.last)

    def test_tables_of_another_version(self):
        """A change that fits by chance can mean something else there."""
        change = self.change()
        with self.second.write() as db:
            db.execute("PRAGMA user_version = 99")
        self.assertEqual(self.following.state()["version"], 99)
        self.refuses(change)

    def test_a_part_that_does_not_fit(self):
        """Nothing of it counts then."""
        before, last = self.dump(self.second), self.last
        self.following.fill(0, '[["nothing", null, ["x"]]]')
        with self.assertRaises(MirrorRefused):
            self.complete('[["nothing", null, ["x"]]]')
        self.assertEqual(self.dump(self.second), before)
        self.assertPosition(**last)
        with self.assertRaises(MirrorRefused):
            self.following.fill(0, "no list")

    def test_the_one_in_charge_follows_nobody(self):
        """A message from before can still be on its way."""
        change = self.change()
        with self.second.write() as db:
            lead(db, history="one", note=lambda *_: None)
        self.refuses(change)
        self.following.fill(0, "[]")
        with self.assertRaises(Refusal):
            self.complete("[]")
        expected = self.following.state()
        self.assertEqual(expected.pop("place"), "first")
        self.assertIn(["one", 4], expected["former"])
        # Only when another one is in charge, this one gets everything from there.
        before = self.dump(self.second)
        self.following.begin()
        self.assertEqual(self.dump(self.second), before)
        # But it says how far it was itself, so that nobody loses that by mistake.
        self.assertPosition(**expected)
        self.refuses(change)
        self.fill()
        # For one that follows already, nothing begins again.
        self.following.begin()
        self.assertPosition(**self.last)

    def test_one_that_never_had_another_one(self):
        with self.second.write() as db:
            db.execute("UPDATE mirror SET place = 'none'")
        self.following.fill(0, "[]")
        with self.assertRaises(Refusal):
            self.complete("[]")


if __name__ == "__main__":
    unittest.main()
