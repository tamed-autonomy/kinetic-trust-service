"""Two programs that do one job, and only one of them is in charge at a time."""

from .client import CallFailed, NotReached

__all__ = ["Either", "either"]


def either(clients):
    """Return what asks the one of these programs that is in charge."""
    return Either(clients) if len(clients) > 1 else clients[0]


def _is_in_charge(reply):
    """Tell whether an answer comes from a program that does its job now."""
    return reply.status != 503 or reply.code() != "NOT_IN_CHARGE"


class Either:
    """The clients of these programs. It has the one that answered last in front.

    Nobody can say from outside who is in charge, so this asks one after the other. What
    can have arrived at one of them never goes to another one, because then it could be
    done twice.
    """

    def __init__(self, clients):
        self._clients = list(clients)

    @property
    def server(self):
        """Return the name of the one that is asked first, because it answered last."""
        return self._clients[0].server

    async def ask(self, *question, **more):
        """Do what ``Client.ask`` does, with the one that is in charge."""
        reasons = []
        for client in list(self._clients):
            try:
                reply = await client.ask(*question, **more)
            except NotReached as error:
                reasons.append(str(error))
                continue
            except CallFailed:
                self._put_last(client)
                raise
            if _is_in_charge(reply):
                self._put_first(client)
                return reply
            reasons.append(f"{client.server}: not in charge")
        raise NotReached(f"nobody in charge answers ({'; '.join(reasons)})")

    def _put_first(self, client):
        self._clients.sort(key=lambda each: each is not client)

    def _put_last(self, client):
        self._clients.sort(key=lambda each: each is client)

    async def close(self):
        for client in self._clients:
            await client.close()
