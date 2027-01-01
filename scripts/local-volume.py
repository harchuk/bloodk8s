#!/usr/bin/env python3
"""Narrow trusted local-volume filesystem adapter. No user-provided host paths."""
import os
import re
import stat
import sys

ROOT = "/var/lib/bloodk8s/volumes"
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_BYTES = 1 << 40
TOKEN = re.compile(r"^[0-9a-f]{64}$")


def require(value, message):
    if not value:
        raise ValueError(message)


def open_root(path):
    require(path.startswith("/") and path != "/" and os.path.normpath(path) == path, "invalid dedicated root")
    fd = os.open("/", DIR)
    try:
        for component in path[1:].split("/"):
            nxt = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = nxt
            ancestor = os.fstat(fd)
            mode = stat.S_IMODE(ancestor.st_mode)
            require(ancestor.st_uid in (0, os.geteuid()), "untrusted root ancestry")
            require(not mode & 0o022 or (ancestor.st_uid == 0 and mode & stat.S_ISVTX), "writable root ancestry")
        st = os.fstat(fd)
        require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700, "root is not private/owned")
        return fd
    except BaseException:
        os.close(fd)
        raise


def volume(path, token, mode, size=0):
    require(TOKEN.fullmatch(token), "invalid volume identity")
    require(mode in ("create", "verify"), "invalid operation")
    root_fd = open_root(path)
    try:
        if mode == "create":
            require(4096 <= size <= MAX_BYTES, "invalid requested capacity")
            fs = os.fstatvfs(root_fd)
            require(fs.f_bavail * fs.f_frsize >= size, "insufficient observed free space")
            # Exclusive creation: a state reset or old retained directory is
            # never interpreted as this claim's disk, even if a UID is reused.
            os.mkdir(token, 0o700, dir_fd=root_fd)
        child = os.open(token, DIR, dir_fd=root_fd)
        try:
            st = os.fstat(child)
            require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700, "invalid private directory")
            if mode == "create":
                os.mkdir("data", 0o777, dir_fd=child)
                data = os.open("data", DIR, dir_fd=child)
                try:
                    os.fchmod(data, 0o777)
                    os.fsync(data)
                finally:
                    os.close(data)
                marker = os.open("identity", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=child)
                try:
                    os.write(marker, token.encode("ascii"))
                    os.fsync(marker)
                finally:
                    os.close(marker)
                os.fsync(child)
                os.fsync(root_fd)
            marker = os.open("identity", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=child)
            try:
                st = os.fstat(marker)
                require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size == 64, "invalid marker")
                require(os.read(marker, 65) == token.encode("ascii"), "identity mismatch")
            finally:
                os.close(marker)
            data = os.open("data", DIR, dir_fd=child)
            os.close(data)
            return f"{path}/{token}/data"
        finally:
            os.close(child)
    finally:
        os.close(root_fd)


if __name__ == "__main__":
    try:
        require(len(sys.argv) in (3, 4), "usage: local-volume.py create TOKEN BYTES | verify TOKEN")
        mode, token = sys.argv[1:3]
        require((mode == "create") == (len(sys.argv) == 4), "invalid arguments")
        print(volume(os.environ.get("BLOODK8S_LOCAL_VOLUME_ROOT", ROOT), token, mode, int(sys.argv[3]) if len(sys.argv) == 4 else 0))
    except (OSError, ValueError) as exc:
        # No paths, data or underlying user-controlled filenames in logs.
        print("local volume operation refused", file=sys.stderr)
        sys.exit(1)
