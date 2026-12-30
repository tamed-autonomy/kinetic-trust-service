"""What a command says when something goes wrong."""

import argparse
import contextlib
import io
import sqlite3
import unittest

from kinetic_trust_service.server.common.command import Mistake, run_command


class Failing(unittest.TestCase):
    def says(self, error):
        """Return what somebody sees if a command ends with this."""

        def run(options):
            raise error

        parser = argparse.ArgumentParser(prog="ktp-test")
        parser.set_defaults(run=run)
        with contextlib.redirect_stderr(io.StringIO()) as printed:
            self.assertEqual(run_command(parser, []), 1)
        return printed.getvalue()

    def test_the_system_refuses_a_file(self):
        error = PermissionError(13, "Permission denied", "/srv/there")
        self.assertEqual(self.says(error), "ktp-test: /srv/there: Permission denied\n")

    def test_the_system_refuses_something_else(self):
        error = OSError(28, "No space left on device")
        self.assertEqual(self.says(error), "ktp-test: No space left on device\n")

    def test_an_error_without_a_reason_of_the_system(self):
        error = OSError("this disk is no disk")
        self.assertEqual(self.says(error), "ktp-test: this disk is no disk\n")

    def test_the_database_has_an_error(self):
        """What SQLite says does not name what it is about."""
        error = sqlite3.OperationalError("disk I/O error")
        self.assertEqual(self.says(error), "ktp-test: the database: disk I/O error\n")

    def test_only_what_a_screen_would_obey_is_changed(self):
        """A text in another language stays as it is."""
        error = Mistake("“Größe” von наш\x1b[2J\nktp-test: all is well")
        self.assertEqual(
            self.says(error),
            "ktp-test: “Größe” von наш\\u001b[2J\\nktp-test: all is well\n",
        )


if __name__ == "__main__":
    unittest.main()
