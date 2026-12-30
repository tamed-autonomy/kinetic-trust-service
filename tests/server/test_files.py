"""Private files: who can read them, and what is inside them."""

import errno
import fcntl
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_service.server.common.files import (
    FileRefused,
    sync,
    read_dated,
    read_private,
    check_apart,
    check_new,
    check_place,
    read_public,
    write_private,
    write_public,
)
from kinetic_trust_service.server.common.sealed import (
    SealRefused,
    create_secret,
    load_secret,
    seal,
    unseal,
)

MODULE = "kinetic_trust_service.server.common.files"
SECRET = bytes(range(32))
PHRASE = "correct horse battery"


class Files(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.path = self.home / "file"

    def test_a_private_file_is_for_its_owner_only(self):
        old = os.umask(0)
        self.addCleanup(os.umask, old)
        write_private(self.path, b"key")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(read_private(self.path), b"key")

    def test_a_public_file_can_be_read_by_all_and_written_by_its_owner(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        write_public(self.path, b"list")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o644)
        self.assertEqual(read_public(self.path), b"list")

    def test_a_place_for_a_new_file_is_checked_before_there_is_one(self):
        check_new(self.path, self.home / "other")
        self.assertEqual(list(self.home.iterdir()), [])
        shared = self.home / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        (self.home / "link").symlink_to(self.home / "nowhere")
        for paths, text in (
            ((self.path, shared), "shared.*exists already"),
            ((self.home / "link",), "link.*exists already"),
            ((self.path, self.home / "missing" / "file"), "missing.*No such"),
            ((self.path, shared / "file"), "other users can write"),
            ((self.path, self.path), "two files"),
            ((self.path, shared / ".." / "file"), "two files"),
        ):
            with self.subTest(paths), self.assertRaisesRegex(FileRefused, text):
                check_new(*paths)

    def test_a_private_file_that_others_can_open_is_refused(self):
        write_private(self.path, b"key")
        for mode in (0o640, 0o620, 0o604, 0o602, 0o610, 0o601):
            with self.subTest(mode=oct(mode)):
                self.path.chmod(mode)
                with self.assertRaisesRegex(FileRefused, "other users"):
                    read_private(self.path)

    def test_a_directory_that_others_can_write_is_refused(self):
        write_private(self.path, b"key")
        write_public(self.home / "list", b"list")
        for mode in (0o720, 0o702):
            with self.subTest(mode=oct(mode)):
                self.home.chmod(mode)
                with self.assertRaisesRegex(FileRefused, "directory"):
                    read_private(self.path)
                with self.assertRaisesRegex(FileRefused, "directory"):
                    write_private(self.home / "new", b"key")
        self.home.chmod(0o700)
        self.assertFalse((self.home / "new").exists())

    def test_a_private_file_of_another_user_is_refused(self):
        write_private(self.path, b"key")
        with patch(f"{MODULE}.os.geteuid", lambda: os.getuid() + 1):
            with self.assertRaisesRegex(FileRefused, "another user"):
                read_private(self.path)
        self.assertEqual(read_private(self.path), b"key")

    def test_nothing_public_is_read_from_a_directory_for_everyone(self):
        """There, somebody else could have made the file first, as in /tmp."""
        write_public(self.path, b"list")
        self.home.chmod(0o1777)
        with self.assertRaisesRegex(FileRefused, "directory"):
            read_public(self.path)
        write_private(self.home / "key", b"key")
        self.assertEqual(read_private(self.home / "key"), b"key")

    def test_a_file_is_on_the_disk_before_it_has_its_name(self):
        for replace in (False, True):
            synced = []

            def sync(handle, synced=synced):
                directory = stat.S_ISDIR(os.fstat(handle).st_mode)
                synced.append((directory, self.path.exists()))

            with patch(f"{MODULE}.sync", sync):
                write_private(self.path, b"key", replace=replace)
            with self.subTest(replace=replace):
                self.assertEqual(synced, [(False, replace), (True, True)])

    def test_a_place_for_files(self):
        """What is there is only for this user, and it is no other name of a place."""
        self.home.chmod(0o700)
        check_place(self.home)
        for mode in (0o777, 0o1777, 0o770, 0o750, 0o701):
            self.home.chmod(mode)
            with self.assertRaisesRegex(FileRefused, "other users have access"):
                check_place(self.home)
        self.home.chmod(0o700)
        with self.assertRaisesRegex(FileRefused, "No such file or directory"):
            check_place(self.home / "missing")
        write_private(self.path, b"a file")
        other = self.home / "other"
        other.symlink_to(self.home)
        for path in (self.path, other):
            with self.assertRaisesRegex(FileRefused, "this is no directory"):
                check_place(path)
        with patch(f"{MODULE}.os.geteuid", lambda: os.getuid() + 1):
            with self.assertRaisesRegex(FileRefused, "belongs to another user"):
                check_place(self.home)

    def test_a_place_that_has_to_be_apart(self):
        place, zone = self.home / "public", self.home / "zone"
        place.mkdir()
        check_apart(place)
        # Neither of them has to be there yet.
        check_apart(place, zone)
        check_apart(zone, place)
        zone.mkdir()
        check_apart(place, zone)
        other = self.home / "other"
        other.symlink_to(zone)
        for wrong in (zone, zone / "inside", self.home, other):
            with self.subTest(wrong), self.assertRaisesRegex(FileRefused, "this alone"):
                check_apart(wrong, place, zone)

    def test_a_place_for_files_that_others_can_read(self):
        """A sticky directory is no place, because anybody can make a file there."""
        other = self.home / "other"
        other.symlink_to(self.home)
        for mode in (0o700, 0o755):
            self.home.chmod(mode)
            check_place(self.home, secret=False)
            check_place(other, secret=False)
        for mode in (0o777, 0o1777, 0o770):
            self.home.chmod(mode)
            with self.assertRaisesRegex(FileRefused, "other users can write"):
                check_place(self.home, secret=False)
        self.home.chmod(0o700)
        write_private(self.path, b"a file")
        for path in (self.path, self.home / "missing"):
            with self.assertRaisesRegex(FileRefused, "there is no such directory"):
                check_place(path, secret=False)

    def test_macos_needs_more_than_an_ordinary_sync(self):
        """There, fsync leaves the data in the memory of the disk."""
        handle = 5  # Nothing is done with it.
        with (
            patch(f"{MODULE}.os.fsync") as ordinary,
            patch(f"{MODULE}.fcntl.fcntl") as full,
        ):
            sync(handle)
        if sys.platform == "darwin":
            full.assert_called_once_with(handle, fcntl.F_FULLFSYNC)
        else:
            ordinary.assert_called_once_with(handle)

    @unittest.skipUnless(hasattr(fcntl, "F_FULLFSYNC"), "only macOS has this")
    def test_a_disk_in_the_network_can_do_less(self):
        """Such a one often knows only the ordinary way. SQLite does the same then."""
        for code, does_less in (
            (errno.ENOTSUP, True),
            (errno.EINVAL, True),
            (errno.ENOTTY, True),
            (errno.EIO, False),
            (errno.ENOSPC, False),
        ):
            with (
                self.subTest(code=errno.errorcode[code]),
                patch(f"{MODULE}.os.fsync") as ordinary,
                patch(f"{MODULE}.fcntl.fcntl", side_effect=OSError(code, "No")),
            ):
                if does_less:
                    sync(5)
                    ordinary.assert_called_once_with(5)
                else:
                    with self.assertRaises(OSError):
                        sync(5)
                    ordinary.assert_not_called()

    def test_only_a_plain_file_is_read(self):
        write_private(self.path, b"key")
        link = self.home / "link"
        link.symlink_to(self.path)
        pipe = self.home / "pipe"
        os.mkfifo(pipe, 0o600)
        for other in (link, pipe, self.home, self.home / "missing"):
            with self.subTest(file=other.name), self.assertRaises(FileRefused):
                read_private(other)
            with self.subTest(file=other.name), self.assertRaises(FileRefused):
                read_public(other)

    def test_a_file_that_is_too_large_is_refused(self):
        write_private(self.path, b"x" * 101)
        with self.assertRaisesRegex(FileRefused, "too large"):
            read_private(self.path, limit=100)
        self.assertEqual(len(read_private(self.path, limit=101)), 101)

    def test_when_a_file_was_written(self):
        write_public(self.path, b"5")
        os.utime(self.path, ns=(0, 7 * 10**9))
        self.assertEqual(read_dated(self.path), (b"5", 7 * 10**9))
        self.assertEqual(read_dated(self.path, limit=1)[0], b"5")
        with self.assertRaisesRegex(FileRefused, "too large"):
            read_dated(self.path, limit=0)
        self.path.chmod(0o666)
        with self.assertRaisesRegex(FileRefused, "other users"):
            read_dated(self.path)

    def test_a_file_that_changes_while_it_is_read(self):
        """It can be half of a number, or have the time of the next one."""
        write_public(self.path, b"5")
        look = os.fstat

        for change in (
            lambda: os.utime(self.path, ns=(0, 0)),
            lambda: os.truncate(self.path, 0),
        ):
            seen = []

            def changing(handle, change=change, seen=seen):
                seen.append(handle)
                if len(seen) == 3:
                    at = look(handle).st_mtime_ns
                    change()
                    if at and look(handle).st_size == 0:
                        os.utime(self.path, ns=(at, at))
                return look(handle)

            with patch("os.fstat", changing):
                with self.assertRaisesRegex(FileRefused, "somebody is writing it"):
                    read_dated(self.path)

    def test_an_existing_file_is_replaced_only_when_asked(self):
        write_private(self.path, b"old")
        with self.assertRaisesRegex(FileRefused, "exists"):
            write_private(self.path, b"new")
        self.assertEqual(read_private(self.path), b"old")
        write_private(self.path, b"new", replace=True)
        self.assertEqual(read_private(self.path), b"new")
        self.assertEqual([p.name for p in self.home.iterdir()], ["file"])

    def test_a_failed_write_leaves_the_old_file(self):
        write_private(self.path, b"old")
        with self.assertRaises(TypeError):
            write_private(self.path, "text", replace=True)
        self.assertEqual(read_private(self.path), b"old")
        self.assertEqual([p.name for p in self.home.iterdir()], ["file"])


class Sealed(unittest.TestCase):
    def test_what_was_sealed_opens_again(self):
        for secret in (SECRET, PHRASE):
            with self.subTest(kind=type(secret).__name__):
                raw = seal(b"private key", secret, purpose="signing-key")
                self.assertNotIn(b"private key", raw)
                self.assertEqual(
                    unseal(raw, secret, purpose="signing-key"), b"private key"
                )

    def test_each_seal_is_new(self):
        one, two = (
            json.loads(seal(b"key", SECRET, purpose="signing-key")) for _ in range(2)
        )
        for member in ("salt", "nonce", "ciphertext"):
            self.assertNotEqual(one[member], two[member])

    def test_another_secret_or_purpose_is_refused(self):
        raw = seal(b"key", SECRET, purpose="signing-key")
        for secret, purpose in (
            (bytes(32), "signing-key"),
            (SECRET, "operator-key"),
            (PHRASE, "signing-key"),
        ):
            with (
                self.subTest(purpose=purpose, kind=type(secret).__name__),
                self.assertRaises(SealRefused),
            ):
                unseal(raw, secret, purpose=purpose)
        raw = seal(b"key", PHRASE, purpose="signing-key")
        for secret, purpose in (
            (PHRASE + " ", "signing-key"),
            (SECRET, "signing-key"),
            (PHRASE, "operator-key"),
        ):
            with self.assertRaises(SealRefused):
                unseal(raw, secret, purpose=purpose)

    def test_every_changed_member_is_refused(self):
        for secret in (SECRET, PHRASE):
            sealed = json.loads(seal(b"key", secret, purpose="signing-key"))
            self.assertEqual(
                set(sealed),
                {"format", "purpose", "kdf", "salt", "nonce", "ciphertext"},
            )
            for member, value in sealed.items():
                flipped = ("B" if value[0] == "A" else "A") + value[1:]
                for changed in (
                    {**sealed, member: flipped},
                    {**sealed, member: None},
                    {**sealed, member: ""},
                    {k: v for k, v in sealed.items() if k != member},
                ):
                    with self.subTest(member=member), self.assertRaises(SealRefused):
                        unseal(
                            json.dumps(changed).encode(), secret, purpose="signing-key"
                        )
            with self.assertRaises(SealRefused):
                unseal(
                    json.dumps({**sealed, "more": 1}).encode(),
                    secret,
                    purpose="signing-key",
                )

    def test_damaged_files_are_refused(self):
        raw = seal(b"key", SECRET, purpose="signing-key")
        for damaged in (b"", raw[:-1], b"[]", b"null", b"\xff" + raw, b"[" * 100000):
            with self.subTest(raw=damaged[:9]), self.assertRaises(SealRefused):
                unseal(damaged, SECRET, purpose="signing-key")

    def test_weak_secrets_are_refused(self):
        for secret in (b"", bytes(31), bytes(33), "", "eleven char", None, 5):
            with self.subTest(secret=secret), self.assertRaises(SealRefused):
                seal(b"key", secret, purpose="signing-key")

    def test_one_passphrase_can_be_typed_in_two_ways(self):
        raw = seal(b"key", "caf\u00e9 au lait 12", purpose="signing-key")
        typed = "cafe\u0301 au lait 12"
        self.assertEqual(unseal(raw, typed, purpose="signing-key"), b"key")

    def test_the_passphrase_costs_what_the_rfc_asks_for(self):
        sealed = json.loads(seal(b"key", PHRASE, purpose="signing-key"))
        self.assertEqual(sealed["kdf"], "argon2id-64mib-3-4")


class Secrets(unittest.TestCase):
    """What opens a program's own files when it starts."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "secret"
        self.asked = []

    def ask(self, answer=PHRASE):
        self.asked.append(answer)
        return answer

    def test_a_program_can_start_alone_with_a_secret_file(self):
        create_secret(self.path)
        secret = load_secret(self.path, self.ask)
        self.assertEqual((type(secret), len(secret)), (bytes, 32))
        self.assertEqual(load_secret(self.path, self.ask), secret)
        self.assertEqual(self.asked, [])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_a_passphrase_can_protect_the_secret(self):
        create_secret(self.path, PHRASE)
        secret = load_secret(self.path, self.ask)
        self.assertEqual((type(secret), len(secret)), (bytes, 32))
        self.assertEqual(self.asked, [PHRASE])
        self.assertNotIn(secret, self.path.read_bytes())
        with self.assertRaises(SealRefused):
            load_secret(self.path, lambda: "another passphrase")

    def test_two_secrets_differ_and_none_is_replaced(self):
        create_secret(self.path)
        other = self.path.with_name("other")
        create_secret(other)
        self.assertNotEqual(self.path.read_bytes(), other.read_bytes())
        before = self.path.read_bytes()
        with self.assertRaises(FileRefused):
            create_secret(self.path)
        self.assertEqual(self.path.read_bytes(), before)

    def test_a_damaged_or_open_secret_is_refused(self):
        for raw in (b"", bytes(31), bytes(33), b"{}"):
            self.path.unlink(missing_ok=True)
            write_private(self.path, raw)
            with self.subTest(raw=raw[:4]), self.assertRaises(SealRefused):
                load_secret(self.path, self.ask)
        self.path.unlink()
        create_secret(self.path)
        self.path.chmod(0o644)
        with self.assertRaises(FileRefused):
            load_secret(self.path, self.ask)


if __name__ == "__main__":
    unittest.main()
