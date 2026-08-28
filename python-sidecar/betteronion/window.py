"""Packet-budget windowing.

Matrices are comparable to each other only if they cover comparable amounts of
traffic, which is why the GraphChallenge model windows by packet count rather
than by wall-clock time (json2grb's own -w default is 1 << 17 packets). A
time-based window makes a busy minute and a quiet minute produce wildly
different matrices, which adds noise to every baseline computed across them.

The UTC day boundary is a second, independent flush condition. Without it a
quiet sensor never reaches the budget and never emits a matrix at all -- the
failure is silent, which is the worst kind. The day was chosen over an
arbitrary timeout because Zeek already organises its logs into day folders, so
window boundaries line up with how the source data is filed.
"""
import json
import os

__all__ = ["Window"]


class Window:
    def __init__(self, path, max_packets):
        self.path = path
        self.max_packets = max_packets
        self.lines = []
        self.packets = 0
        self.day = None
        self.load()

    # -- persistence ------------------------------------------------------
    def load(self):
        try:
            with open(self.path) as f:
                d = json.load(f)
            self.lines = d.get("lines", [])
            self.packets = d.get("packets", 0)
            self.day = d.get("day")
        except (FileNotFoundError, ValueError, OSError):
            self.lines, self.packets, self.day = [], 0, None

    def save(self):
        parent = os.path.dirname(self.path)
        if parent:                      # "" for a bare filename; makedirs("") raises
            os.makedirs(parent, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"lines": self.lines, "packets": self.packets,
                       "day": self.day}, f)
        os.replace(tmp, self.path)

    # -- accumulation -----------------------------------------------------
    def add(self, line, packets):
        self.lines.append(line)
        self.packets += packets

    def is_full(self):
        """True once the budget is met: the reader MUST stop adding here.

        The budget is a ceiling, not a floor. Reading every available byte and
        only then asking should_flush() makes the window
        max(budget, one poll interval of traffic) -- on a busy sensor that is
        just time-based batching again, and after an outage it is the whole
        backlog in one list, which is how the process gets OOM-killed before it
        can commit any offsets and so never makes forward progress.

        max_packets <= 0 disables the ceiling (collect everything each poll),
        which with should_flush() below means "one matrix per poll" -- the
        escape hatch for anyone who deliberately wants time-based batching.
        """
        return self.max_packets > 0 and self.packets >= self.max_packets

    def should_flush(self, now_utc):
        if not self.lines:
            return False
        if self.packets >= self.max_packets:
            return True
        return self.day is not None and now_utc.strftime("%Y-%m-%d") != self.day

    def reset(self, now_utc):
        self.lines = []
        self.packets = 0
        self.day = now_utc.strftime("%Y-%m-%d")
