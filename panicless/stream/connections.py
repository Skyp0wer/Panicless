"""Keep a stream handler reachable until its connection has finished.

This standalone module is also copied to the isolated relay and Tor test helper.
"""

import asyncio
from functools import wraps


def tracked(handler):
    # The loop keeps weak references to tasks. A waiting reader and its task
    # alone can form an unreachable cycle while a connection is in progress.
    pending = set()

    @wraps(handler)
    async def connected(*args, **kwargs):
        task = asyncio.current_task()
        pending.add(task)
        try:
            return await handler(*args, **kwargs)
        finally:
            pending.discard(task)

    return connected
