"""Somebody with a certificate of the zone, who asks its programs."""

from .certificates import Revocations, component_id
from .client import Client

__all__ = ["Member"]


class Member:
    """Somebody of one ``kind``, as their certificate names them."""

    # The kind in that certificate.
    kind = None

    def __init__(self, identity, declaration):
        caller = identity.caller()
        if caller.kind != self.kind:
            raise ValueError(f"{caller.ktp_id} is no {self.kind}")
        self.ktp_id = caller.ktp_id
        self._links = []

    def _link(self, kind, identity, declaration):
        """Return a client for a program of the zone, which ends with this object."""
        address = declaration.program(kind)
        client = Client(
            identity,
            (address["host"], address["port"]),
            component_id(kind, declaration.zone, address["name"]),
            revocations=Revocations(identity.revoked, identity.authority),
            declaration=declaration.tag,
        )
        self._links.append(client)
        return client

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self.close()

    async def close(self):
        for client in self._links:
            await client.close()
