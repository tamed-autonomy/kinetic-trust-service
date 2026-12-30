"""Work with a disk that may never answer."""

import asyncio
import threading
from contextlib import suppress

__all__ = ["apart"]


async def apart(work, *, name):
    """Do ``work`` in a thread of its own. A disk can take for ever to answer, and then
    nobody else has to wait for it, also not the end of the program."""
    loop = asyncio.get_running_loop()
    answer = loop.create_future()

    def tell(set_it, found):
        if not answer.done():
            set_it(found)

    def run():
        try:
            found = answer.set_result, work()
        except BaseException as error:
            found = answer.set_exception, error
        # The program can be over by now.
        with suppress(RuntimeError):
            loop.call_soon_threadsafe(tell, *found)

    threading.Thread(target=run, name=name, daemon=True).start()
    return await answer
