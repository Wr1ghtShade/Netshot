"""
core/pace.py - one shared pace for every connection NetShot opens to the targets, used by the
"discret" and "furtif" scan profiles (stealth.py). Same behaviour as pace.go (netshot-go).

Each connection reserves the next free slot; two slots are separated by a random gap drawn in
[min, max] seconds, whatever thread or task asks (ports, pages, folders, files, WAF probe, banners,
TLS handshakes, UDP probes, IPv6 parity, certificate pivot). Arrêter cuts every wait short.
Off (no wait at all) when no range is set, so the standalone tools of the interface are not slowed.
"""

import asyncio
import random
import threading
import time


class Pacer:
    def __init__(self):
        self.lock = threading.Lock()
        self.delay = None
        self.stop = None
        self.next = 0.0
        self.count = 0

    def configure(self, delay, stop=None):
        """delay: (min, max) seconds, or None to turn the pace off."""
        with self.lock:
            self.delay = delay if delay and delay[1] > 0 else None
            self.stop, self.next, self.count = stop, 0.0, 0

    @property
    def active(self):
        return self.delay is not None

    def _reserve(self):
        """Seconds to wait before this connection; books the slot of the next one."""
        with self.lock:
            if self.delay is None:
                return 0.0
            now = time.monotonic()
            start = max(now, self.next)
            lo, hi = self.delay
            self.next = start + (random.uniform(lo, hi) if hi > lo else lo)
            self.count += 1
            return start - now

    def _stopped(self, stop):
        stop = stop or self.stop
        return bool(stop and stop.is_set())

    def wait(self, stop=None):
        """Blocking version (threads: TLS, UDP, IPv6, certificates)."""
        end = time.monotonic() + self._reserve()
        while not self._stopped(stop) and (left := end - time.monotonic()) > 0:
            time.sleep(min(0.25, left))

    async def await_slot(self, stop=None):
        """Asyncio version (ports, pages, folders, files)."""
        end = time.monotonic() + self._reserve()
        while not self._stopped(stop) and (left := end - time.monotonic()) > 0:
            await asyncio.sleep(min(0.25, left))


PACER = Pacer()
