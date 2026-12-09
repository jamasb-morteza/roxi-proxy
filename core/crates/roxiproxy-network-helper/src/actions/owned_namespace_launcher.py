# Fixed trusted fixture trampoline; no user-supplied executable or arguments.
import ctypes
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(1, 9, 0, 0, 0) == 0
assert os.getppid() == int(sys.argv[1])
assert libc.close_range(3, 4294967295, 0) == 0
os.execv(sys.argv[2], sys.argv[2:])
