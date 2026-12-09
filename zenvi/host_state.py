import logging
import os
import sys

from redis import Redis
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry

logger = logging.getLogger(__name__)
HEARTBEAT_SECONDS = 10
HEARTBEAT_TTL = 35


def connection():
    url = os.environ.get("ZENVI_HOST_STATE_URL")
    if not url:
        return None
    return Redis.from_url(
        url, decode_responses=True, socket_connect_timeout=0.5, socket_timeout=0.5,
        retry=Retry(NoBackoff(), 0),
    )


def report(name, value, *, expires=None):
    try:
        client = connection()
        if client is not None:
            with client:
                client.set(f"defectmy:host-state:{name}", value, ex=expires)
    except (RedisError, OSError, ValueError):
        logger.debug("Sinal operacional indisponível para %s.", name)


def service_signals():
    client = connection()
    if client is None:
        return None, None
    with client:
        return client.mget("defectmy:host-state:initializer", "defectmy:host-state:beat")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        report("initializer", sys.argv[1], expires=3600 if sys.argv[1] == "running" else None)
