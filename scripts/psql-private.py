"""Pass a reset DSN to psql using libpq's environment names, never argv."""
import ctypes as c
import ctypes.util
import os
import sys


class Option(c.Structure):
    # PQconninfoOption from libpq-fe.h
    _fields_ = [(key, c.c_char_p) for key in
                ("keyword", "envvar", "compiled", "val", "label", "dispchar")] + [("dispsize", c.c_int)]


def main():
    library = ctypes.util.find_library("pq")
    if not library:
        sys.exit("libpq is required to parse the database DSN")
    pq = c.CDLL(library)
    pq.PQconninfoParse.argtypes = [c.c_char_p, c.POINTER(c.c_char_p)]
    pq.PQconninfoParse.restype = c.POINTER(Option)
    pq.PQconninfoFree.argtypes = [c.POINTER(Option)]
    pq.PQconninfoFree.restype = None
    dsn = os.environb.pop(b"ARTEX_PG_DSN")
    options = pq.PQconninfoParse(dsn, None)
    if not options:
        sys.exit("Invalid PostgreSQL DSN")
    try:
        for option in options:
            if not option.keyword:
                break
            if option.val is not None:
                if not option.envvar or not option.envvar.startswith(b"PG"):
                    sys.exit("Unsupported DSN option. Use individual connection settings.")
                os.environb[option.envvar] = option.val
    finally:
        pq.PQconninfoFree(options)
    os.execvp("psql", ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-q"])


if __name__ == "__main__":
    main()
