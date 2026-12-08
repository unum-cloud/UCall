"""HTTP servers and clients with typed handlers, request batching and Noise, polled by threads the application owns.

File: python/ucall/__init__.py
Author: Ash Vardanian
Date: March 13, 2023
"""

from ucall.lib import *
from ucall.lib import __version__


async def _until_final(pending, finish):
    """Awaits an outcome the library has no wake-up for, polling `pending()` between other tasks.

    While it is pending, it is re-polled on the next turn of the running loop through a future
    `loop.call_soon` resolves, never sleeping, so no thread ever waits on the library; `finish()` then
    reads the final outcome, which returns at once.
    """
    import asyncio

    def resolve(turn):
        # A cancelled task leaves its turn done; setting it again logs and keeps the task alive.
        if not turn.done():
            turn.set_result(None)

    loop = asyncio.get_running_loop()
    while pending():
        turn = loop.create_future()
        loop.call_soon(resolve, turn)
        await turn
    return finish()
