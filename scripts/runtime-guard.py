#!/usr/bin/env python3
"""Linux dedicated runtime fencing. No production path override is supported."""
import fcntl
import os
from pathlib import Path
import socket
import stat
import struct
import sys

RUNTIME = Path("/run/bloodk8s")
LOCK = "runtime-owner.lock"
SOCKET = "containerd.sock"
CONFIG = b"/var/lib/bloodk8s/network/containerd.toml"
PID_ENV = "BLOODK8S_RUNTIME_OWNER_PID"
FD_ENV = "BLOODK8S_RUNTIME_OWNER_FD"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def private_directory(directory, uid):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        require(st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o700,
                "runtime directory must be owned by the runtime user and mode 0700")
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_lock(st, uid):
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
            st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o600,
            "runtime lock must be a private regular file with one link")


def acquire(directory, uid):
    """Keep this inode permanently; never unlink it while competing owners exist."""
    dfd = private_directory(directory, uid)
    fd = None
    try:
        fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC |
                     os.O_NONBLOCK, 0o600, dir_fd=dfd)
        private_lock(os.fstat(fd), uid)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise RuntimeError("dedicated runtime already has a control-plane owner") from e
        current = os.stat(LOCK, dir_fd=dfd, follow_symlinks=False)
        require(os.path.samestat(current, os.fstat(fd)), "runtime lock inode changed")
        return fd
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    finally:
        os.close(dfd)


def check_socket(directory, uid):
    """Refuse a symlink, non-socket, foreign owner or non-dedicated listener."""
    dfd = private_directory(directory, uid)
    try:
        st = os.stat(SOCKET, dir_fd=dfd, follow_symlinks=False)
        require(stat.S_ISSOCK(st.st_mode) and st.st_uid == uid and
                stat.S_IMODE(st.st_mode) == 0o600,
                "dedicated containerd socket must be owned by the runtime user and mode 0600")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(directory / SOCKET))
            pid, peer_uid, _ = struct.unpack("3i", client.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        require(pid > 0 and peer_uid == uid, "foreign containerd peer")
        proc = Path("/proc") / str(pid)
        exe = os.readlink(proc / "exe")
        args = (proc / "cmdline").read_bytes().split(b"\0")
        dedicated = any(a == b"--config=" + CONFIG for a in args) or any(
            a == b"--config" and i + 1 < len(args) and args[i + 1] == CONFIG
            for i, a in enumerate(args))
        require(Path(exe).name == "containerd" and dedicated,
                "socket peer is not the dedicated containerd process")
        require(os.path.samestat(st, os.stat(SOCKET, dir_fd=dfd, follow_symlinks=False)),
                "dedicated containerd socket inode changed")
    finally:
        os.close(dfd)


def ancestor(pid):
    """Use real kernel ancestry, not a caller-supplied environment claim."""
    current = os.getppid()
    for _ in range(64):
        if current == pid:
            return True
        if current <= 1:
            break
        status = (Path("/proc") / str(current) / "status").read_text()
        current = next(int(line.split()[1]) for line in status.splitlines()
                       if line.startswith("PPid:"))
    return False


def owns_flock(info, owner_pid):
    for line in info.splitlines():
        fields = line.split()
        if (len(fields) == 9 and fields[0] == "lock:" and
                fields[2:5] == ["FLOCK", "ADVISORY", "WRITE"] and
                fields[5] == str(owner_pid) and fields[7:] == ["0", "EOF"]):
            return True
    return False


def verify_owner(directory, uid):
    raw_pid = os.environ.get(PID_ENV, "")
    raw_fd = os.environ.get(FD_ENV, "")
    require(raw_pid.isascii() and raw_pid.isdigit() and raw_fd.isascii() and raw_fd.isdigit(),
            "runtime owner proof missing")
    pid, fd = int(raw_pid), int(raw_fd)
    require(pid > 1 and fd >= 3 and ancestor(pid), "runtime owner is not a live ancestor")
    dfd = private_directory(directory, uid)
    try:
        st = os.stat(LOCK, dir_fd=dfd, follow_symlinks=False)
        private_lock(st, uid)
        proc = Path("/proc") / str(pid)
        require(os.path.samestat(st, (proc / "fd" / str(fd)).stat()),
                "runtime owner lock inode mismatch")
        # fdinfo reports locks on the actual open file description; only an
        # exclusive whole-file FLOCK by the supervisor PID is accepted.
        require(owns_flock((proc / "fdinfo" / str(fd)).read_text(), pid),
                "runtime owner does not hold the exclusive flock")
    finally:
        os.close(dfd)


def verify_closure_owner(directory, uid):
    """Closing the dedicated dataplane must remain possible with dead CRI.

    In addition to live ancestor identity, require this process to hold the
    same kernel-locked open file description, keeping a replacement owner
    fenced until this operation exits. Merely knowing PID/FD or independently
    opening the same inode does not transfer the lock.
    """
    verify_owner(directory, uid)
    pid = int(os.environ[PID_ENV])
    fd = int(os.environ[FD_ENV])
    dfd = private_directory(directory, uid)
    try:
        st = os.stat(LOCK, dir_fd=dfd, follow_symlinks=False)
        private_lock(st, uid)
        require(os.path.samestat(st, os.fstat(fd)), "closure did not inherit the owner lock inode")
        require(owns_flock((Path("/proc/self/fdinfo") / str(fd)).read_text(), pid),
                "closure did not inherit the owner's locked open file description")
        verify_owner(directory, uid)
    finally:
        os.close(dfd)


def launch(directory, uid, command, *, verify_socket=True):
    fd = acquire(directory, uid)
    try:
        if verify_socket:
            check_socket(directory, uid)
        os.set_inheritable(fd, True)
        os.environ[PID_ENV] = str(os.getpid())
        os.environ[FD_ENV] = str(fd)
        os.execvp(command[0], command)
    finally:
        os.close(fd)


def main():
    require(sys.platform == "linux" and os.geteuid() == 0,
            "dedicated runtime guard requires Linux root")
    require(Path("/run").resolve(strict=True) == Path("/run"), "invalid runtime parent")
    require(len(sys.argv) >= 2, "usage: runtime-guard.py launch COMMAND... | verify | verify-closure")
    if sys.argv[1] == "launch" and len(sys.argv) > 2:
        launch(RUNTIME, 0, sys.argv[2:])
    elif sys.argv[1:] == ["verify"]:
        verify_owner(RUNTIME, 0)
        check_socket(RUNTIME, 0)
    elif sys.argv[1:] == ["verify-closure"]:
        verify_closure_owner(RUNTIME, 0)
    else:
        raise RuntimeError("invalid runtime guard operation")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, StopIteration) as exc:
        print(f"Runtime guard refused: {exc}", file=sys.stderr)
        sys.exit(1)
