from time import monotonic

from celery.beat import PersistentScheduler

from .host_state import HEARTBEAT_SECONDS, HEARTBEAT_TTL, report


class HostBeatScheduler(PersistentScheduler):
    _last_report = None

    def tick(self, *args, **kwargs):
        delay = super().tick(*args, **kwargs)
        now = monotonic()
        if self._last_report is None or now - self._last_report >= HEARTBEAT_SECONDS:
            report("beat", "running", expires=HEARTBEAT_TTL)
            self._last_report = now
        return min(delay, HEARTBEAT_SECONDS)
