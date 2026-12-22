"""Run the local unit suite and fail on observed in-process ResourceWarnings.

CPython 3.13+ reports unclosed SQLite connections during finalization.
Do not turn these warnings into exceptions inside destructors: they can become
unraisable exceptions and leave unittest's result green.
"""
import gc
from pathlib import Path
import sys
import unittest
import warnings

def main():
    with warnings.catch_warnings(record=True) as observed:
        warnings.simplefilter("always", ResourceWarning)
        suite=unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parent))
        result=unittest.TextTestRunner(verbosity=1).run(suite)
        del suite
        gc.collect()
        leaks=[w for w in observed if issubclass(w.category,ResourceWarning)]
        for warning in leaks:
            print(f"{warning.filename}:{warning.lineno}: {warning.category.__name__}: {warning.message}",file=sys.stderr)
        print(f"Observed in-process resource warnings: {len(leaks)}")
        return 0 if result.wasSuccessful() and not leaks else 1

if __name__=="__main__":
    raise SystemExit(main())
