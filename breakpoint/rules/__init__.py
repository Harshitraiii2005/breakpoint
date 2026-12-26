"""Rules (ADR 0001, 0002): one module per domain. Importing the package imports every module in it, sorted by name, so
each registers its checks (rules/registry.py); a new module needs no list edited. The built file holds them all."""

import importlib
import pkgutil

if __package__:
    for _m in sorted(m.name for m in pkgutil.iter_modules(__path__)):
        importlib.import_module(f"{__name__}.{_m}")
