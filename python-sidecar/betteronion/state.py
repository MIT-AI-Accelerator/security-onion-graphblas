"""Persistent read offsets, keyed by inode.

Keying by path would double-count on rotation: when an already-read file is
renamed to another name that still matches the glob (Security Onion uses
eve-*.json), the new path looks unseen and gets re-read from zero. Inodes
follow a file through renames, so each file is read exactly once.
"""
import json
import os

__all__ = ["OffsetStore"]


class OffsetStore:
    def __init__(self, path):
        self.path = path
        self._entries = {}
        self.load()

    def load(self):
        try:
            with open(self.path) as f:
                self._entries = json.load(f).get("files", {})
        except (FileNotFoundError, ValueError, OSError):
            self._entries = {}

    def save(self):
        parent = os.path.dirname(self.path)
        if parent:                      # "" for a bare filename; makedirs("") raises
            os.makedirs(parent, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"files": self._entries}, f)
        os.replace(tmp, self.path)          # atomic

    def offset_for(self, st):
        """Byte offset to resume from for the file with this stat result."""
        entry = self._entries.get(str(st.st_ino), {})
        offset = entry.get("offset", 0)
        if st.st_size < offset:
            return 0                        # truncated in place
        return offset

    def record(self, st, path, offset):
        self._entries[str(st.st_ino)] = {"path": path, "offset": offset}
