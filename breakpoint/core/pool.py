"""Per-file work in worker processes, with a no-progress limit: a stuck worker ends the scan instead of hanging it."""

import multiprocessing
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ProcessPoolExecutor, wait
from typing import TypeVar

PoolIn = TypeVar("PoolIn")
PoolOut = TypeVar("PoolOut")

CHUNK = 32  # files per task, as Executor.map(chunksize=32) did


def chunk_map(fn: Callable[[PoolIn], PoolOut], chunk: Sequence[PoolIn]) -> list[PoolOut]:
    return [fn(x) for x in chunk]


def pool_map(
    fn: Callable[[PoolIn], PoolOut], items: Sequence[PoolIn], jobs: int, stall_limit: float
) -> tuple[list[PoolOut], int]:
    """(results, items not done): fn over items in `jobs` processes, in order. If no chunk finishes for stall_limit
    seconds, the workers are killed and the finished chunks' results come back with the count left undone. The clock
    is time.monotonic, which stops while the machine sleeps, so a laptop closed mid-scan isn't a stall. A worker that
    dies raises BrokenProcessPool, as Executor.map does."""
    chunks = [items[i : i + CHUNK] for i in range(0, len(items), CHUNK)]
    before = set(threading.enumerate())
    stalled = False
    with ProcessPoolExecutor(jobs) as ex:
        futures = [ex.submit(chunk_map, fn, c) for c in chunks]
        manager = managers_since(before)
        pending, last = set(futures), time.monotonic()
        while pending:
            done, pending = wait(pending, timeout=min(1.0, stall_limit), return_when=FIRST_COMPLETED)
            if done:
                last = time.monotonic()
            elif time.monotonic() - last >= stall_limit:
                ex.shutdown(wait=False, cancel_futures=True)
                stop(manager)
                stalled = True
                break
    if not stalled:
        return [r for f in futures for r in f.result()], 0
    out = finished(futures)
    return out, len(items) - len(out)


def managers_since(before: set[threading.Thread]) -> list[threading.Thread]:
    """The executor's manager thread: started by the first submit, so it is the one that wasn't there before."""
    return [t for t in threading.enumerate() if t not in before and type(t).__name__ == "_ExecutorManagerThread"]


def finished(futures: list[Future[list[PoolOut]]]) -> list[PoolOut]:
    """The results of the chunks that completed; cancelled and failed ones count as not done."""
    return [r for f in futures if f.done() and not f.cancelled() and f.exception() is None for r in f.result()]


def stop(manager: list[threading.Thread]) -> None:
    """Kill and join the workers until the executor's manager thread has ended: until then it can start another
    worker (Python 3.11 does), and shutdown(wait=False) means nothing else waits for it. At most about 30 s."""
    deadline = time.monotonic() + 30
    while True:
        workers = multiprocessing.active_children()  # this scan's workers: nothing else here starts processes
        for p in workers:
            p.terminate()
        for p in workers:
            p.join()
        for t in manager:
            t.join(0.2)
        if not any(t.is_alive() for t in manager) and not multiprocessing.active_children():
            return
        if time.monotonic() > deadline:
            return
