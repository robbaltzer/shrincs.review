#!/usr/bin/env python3
"""POSIX syscall model of FileStateStore (bdk-dev src/shrincs/state.rs L251-345) when the store
directory is reached through a symlink. It is not the Rust code; it repeats the same open/rename order.
Layout: shared/ (attacker can write, not sticky), shared/store -> intended/, intended/ (wallet only, 0700).
"""
import os, tempfile, stat

KEY = "ab" * 48  # stands in for the 96-hex public key

def path(d, ext): return os.path.join(d, KEY + "." + ext)

def lock(d):  # OpenOptions create_new => O_CREAT|O_EXCL
    p = path(d, "lock"); os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)); return p

def read(d):  # File::open + parse next=N
    with open(path(d, "state")) as f: return int(f.read().strip().split("=")[1])

def write(d, n):  # File::create tmp, fsync, rename onto state, fsync the directory
    t = path(d, "tmp")
    fd = os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o666); os.write(fd, ("next=%d\n" % n).encode()); os.fsync(fd); os.close(fd)
    os.rename(t, path(d, "state"))
    dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)

def reserve(d):  # the store keeps only the PathBuf d and re-resolves it on every call
    lk = lock(d)
    c = read(d); write(d, c + 1)
    os.unlink(lk)  # Lock::drop
    return c

root = tempfile.mkdtemp()
shared, intended, attacker = (os.path.join(root, x) for x in ("shared", "intended", "attacker"))
for d in (shared, intended, attacker): os.mkdir(d)
os.chmod(intended, 0o700)  # only the wallet user may touch the real state
store = os.path.join(shared, "store"); os.symlink(intended, store)

with open(path(intended, "state"), "w") as f: f.write("next=0\n")
used = [reserve(store) for _ in range(5)]
print("wallet used counters:", used, "| intended state:", open(path(intended, "state")).read().strip())

# attacker: needs write access to shared only (symlink + rename there), none to intended
with open(path(attacker, "state"), "w") as f: f.write("next=0\n")
tmp_link = os.path.join(shared, "store.new"); os.symlink(attacker, tmp_link)
os.rename(tmp_link, store)  # atomic swap: store now points at attacker

c = reserve(store)
print("reserve returned counter:", c, "(already used)" if c in used else "(fresh)")
print("intended state:", open(path(intended, "state")).read().strip())
print("attacker state:", open(path(attacker, "state")).read().strip())
assert c in used
print("modes: shared", oct(stat.S_IMODE(os.stat(shared).st_mode)), "intended", oct(stat.S_IMODE(os.stat(intended).st_mode)))
