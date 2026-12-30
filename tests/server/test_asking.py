"""What the two Oracles and the commands do with the answers of other programs."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from kinetic_trust_service.server.common import asking
from kinetic_trust_service.server.common.client import CallFailed, Reply
from kinetic_trust_service.server.common.command import Mistake
from kinetic_trust_service.server.common.start import serve
from kinetic_trust_service.server.enforcement.app import _Oracles
from kinetic_trust_service.server.oracle.standby import Other, referee


def reply(status, value=None):
    return Reply(status, {}, b"" if value is None else json.dumps(value).encode())


REFUSED = reply(409, {"error": {"code": "NOT_IN_STEP", "message": "no"}})


class Asking(unittest.TestCase):
    def assertStrict(self, ask, good):
        """The answer has exactly these members, each of its own type."""
        for name in good:
            for wrong in (1.5, [1], {}):
                with self.subTest(name=name, wrong=wrong):
                    with self.assertRaisesRegex(CallFailed, "expected form"):
                        ask(reply(200, {**good, name: wrong}))
            less = {each: value for each, value in good.items() if each != name}
            with self.subTest(less=name), self.assertRaises(CallFailed):
                ask(reply(200, less))
        with self.assertRaisesRegex(CallFailed, "expected form"):
            ask(reply(200, {**good, "more": 1}))
        with self.assertRaisesRegex(CallFailed, "it answers 409 NOT_IN_STEP"):
            ask(REFUSED)

    def test_the_enforcement_point_says_who_is_in_charge(self):
        good = {
            "number": 1,
            "in_charge": "a",
            "complete": None,
            "history": "h",
            "waits": False,
            "why": None,
        }

        def ask(found):
            return referee(lambda *_, **more: found)({"wish": "look"})

        self.assertEqual(ask(reply(200, good)), good)
        self.assertStrict(ask, good)

    def test_the_standby_says_how_far_it_is(self):
        good = {
            "place": "second",
            "history": "h",
            "number": 1,
            "sure": 1,
            "digest": "d",
            "version": 15,
            "former": [["g", 3]],
            "busy": False,
        }

        def ask(found):
            return Other("two", lambda *_, **more: found).state()

        self.assertEqual(ask(reply(200, good)), good)
        self.assertStrict(ask, good)
        for wrong in (["g"], [["g"]], [[3, "g"]], [["g", 3, 1]], [["g", -1]]):
            with self.subTest(wrong=wrong), self.assertRaises(CallFailed):
                ask(reply(200, {**good, "former": wrong}))

    def test_the_standby_has_not_taken_it(self):
        """Nobody may believe that it has a change that it refused."""
        for call in (
            lambda other: other.take({}),
            lambda other: other.fill(0, "[]"),
            lambda other: other.filled(content=""),
        ):
            call(Other("two", lambda *_, **more: reply(204)))
            with self.assertRaisesRegex(CallFailed, "NOT_IN_STEP"):
                call(Other("two", lambda *_, **more: REFUSED))

    def test_the_state_of_the_one_in_charge(self):
        alone, first = {"charge": None}, {"charge": {"in_charge": True}}
        second = {"charge": {"in_charge": False}}
        for answers, expected in (
            ({"one": alone}, alone),
            ({"one": {}}, {}),
            ({"one": second, "two": first}, first),
        ):
            with patch.object(asking, "ask_each", return_value=(answers, [])):
                self.assertIs(asking.ask_status(None), answers[list(answers)[-1]])
                self.assertEqual(asking.ask_status(None), expected)
        for troubles, text in ((["x: away", "y"], "x: away; y"), ([], "nobody is in")):
            found = {"one": second}, troubles
            with patch.object(asking, "ask_each", return_value=found):
                with self.assertRaisesRegex(Mistake, text):
                    asking.ask_status(None)


class Links(unittest.IsolatedAsyncioTestCase):
    async def test_only_the_one_in_charge_is_asked(self):
        charge = Mock()
        links = {name: Mock(ask=AsyncMock(return_value=name)) for name in ("a", "b")}
        oracles = _Oracles(charge, links)
        for name in ("b", "a"):
            charge.leader.return_value = name
            self.assertEqual(await oracles.ask("GET", "/x"), name)
        charge.leader.return_value = None
        with self.assertRaisesRegex(CallFailed, "no Oracle is in charge"):
            await oracles.ask("GET", "/x")
        for link in links.values():
            link.ask.assert_awaited_once_with("GET", "/x")


class Serving(unittest.IsolatedAsyncioTestCase):
    """One program follows after the other, until somebody ends that."""

    def make(self, stop=None, **more):
        async def run(routes, given):
            if stop is not None:
                stop.set()

        program = SimpleNamespace(run=AsyncMock(side_effect=run), close=Mock())
        return SimpleNamespace(program=program, routes=(), **more)

    async def test_what_comes_next(self):
        stop, noted = Mock(is_set=lambda: False), []
        last = self.make()
        second = self.make(follow_up=Mock(return_value=last))
        first = self.make(follow_up=Mock(return_value=second))
        await serve(first, stop, note=noted.append)
        self.assertEqual(noted, [second, last])
        for made in (first, second, last):
            made.program.run.assert_awaited_once()
            made.program.close.assert_called_once_with()

    async def test_nothing_comes_after_the_end(self):
        stop = Mock(is_set=Mock(return_value=False))
        stop.set = lambda: setattr(stop.is_set, "return_value", True)
        made = self.make(stop, follow_up=Mock())
        await serve(made, stop)
        made.follow_up.assert_not_called()
        made.program.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
