"""Write what the zone tells people outside into files, for any web server.

Somebody outside has no certificate of the zone, so no program of it can answer them.
The Oracle never reads these files, and it goes on if it cannot write them.
"""

import asyncio
import logging
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding

from ..common.apart import apart
from ..common.certificates import CertificateRefused
from ..common.files import (
    FileRefused,
    check_apart,
    check_place,
    read_public,
    write_public,
)
from ..common.publication import sign_page
from ..common.store import StoreClosed

__all__ = ["Publishing"]

_LOG = logging.getLogger("kinetic_trust_service.server")
_PAUSE = 60
# After a failure it tries again sooner.
_AGAIN = 5
_LONGEST_SILENCE = 180
_LARGEST_LIST = 2**26

_steady = time.monotonic


class Publishing:
    """The files in ``place``. ``pages`` returns what each page says, by its name, or
    None as long as this Oracle does not work. ``now`` gives the milliseconds.
    A web server shows everything in there, so it has to be ``apart_from`` the directories
    of the zone."""

    def __init__(self, place, pages, *, identity, now, apart_from):
        self._place = Path(place)
        self._pages = pages
        self._identity = identity
        self._now = now
        self._others = apart_from
        self._failure = None
        self._last = _steady()  # when all of them were written

    def write(self):
        """Write each file anew. Return whether that was possible."""
        try:
            pages = self._pages()
            if pages is None:
                return False
            self._write(pages)
        except StoreClosed:
            # The program ends, and has not waited for this.
            return False
        except (OSError, FileRefused, CertificateRefused, sqlite3.Error) as error:
            why = getattr(error, "strerror", None) or str(error)
            if why != self._failure:
                _LOG.error("the published files were not written: %s", why)
            self._failure = why
            return False
        self._failure, self._last = None, _steady()
        return True

    def _write(self, pages):
        place, identity = self._place, self._identity
        check_place(place, secret=False)
        check_apart(place, *self._others)
        # Somebody has killed the program while it wrote these.
        for left in place.glob(".new-*"):
            left.unlink()
        signer, at = identity.signer(), self._now()
        files = {
            name: sign_page(name, page, signer, at=at) for name, page in pages.items()
        }
        # With these two, somebody outside only needs to know the authority's fingerprint.
        files["authority.pem"] = identity.authority.public_bytes(Encoding.PEM)
        files["revoked.pem"] = read_public(identity.revoked, limit=_LARGEST_LIST)
        for name, raw in files.items():
            write_public(place / name, raw, replace=True)

    async def keep(self):
        """Write them again and again, so that nobody can show old ones for long."""
        while True:
            written = await apart(self.write, name="published")
            await asyncio.sleep(_PAUSE if written else _AGAIN)

    def warnings(self):
        if self._failure is not None:
            return [f"the published files were not written: {self._failure}"]
        if _steady() - self._last > _LONGEST_SILENCE:
            return ["the published files were not written for 3 minutes"]
        return []
