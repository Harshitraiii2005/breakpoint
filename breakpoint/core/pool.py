"""Per-file work in worker processes, with a no-progress limit: a stuck worker ends the scan instead of hanging it."""

import multiprocessing
import time
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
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
    with ProcessPoolExecutor(jobs) as ex:
        futures = [ex.submit(chunk_map, fn, c) for c in chunks]
        pending, last = set(futures), time.monotonic()
        while pending:
            done, pending = wait(pending, timeout=min(1.0, stall_limit), return_when=FIRST_COMPLETED)
            if done:
                last = time.monotonic()
            elif time.monotonic() - last >= stall_limit:
                stop(ex)
                out = [
                    r for f in futures if f.done() and not f.cancelled() and f.exception() is None for r in f.result()
                ]
                return out, len(items) - len(out)
        return [r for f in futures for r in f.result()], 0


def stop(ex: ProcessPoolExecutor) -> None:
    """Cancel what hasn't started, then kill and reap the workers."""
    ex.shutdown(wait=False, cancel_futures=True)
    workers = multiprocessing.active_children()  # this scan's workers: nothing else here starts processes
    for p in workers:
        p.terminate()
    for p in workers:
        p.join()
