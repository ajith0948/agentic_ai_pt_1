"""SIEM adapters: the only way detection and investigation code reads events (FR-ING-06).

``base`` defines the adapter Protocol. ``local`` implements it over the SQLite event store, which is
the default backend. A real SIEM would add another implementation without changing its callers.
"""
