from contextlib import contextmanager
from contextvars import ContextVar


class SyncCancelled(Exception):
    pass


_cancel_if_requested = ContextVar("sync_cancel_if_requested", default=None)


@contextmanager
def cancellation_check(check):
    token = _cancel_if_requested.set(check)
    try:
        yield
    finally:
        _cancel_if_requested.reset(token)


def check_cancellation():
    check = _cancel_if_requested.get()
    if check is not None:
        check()
