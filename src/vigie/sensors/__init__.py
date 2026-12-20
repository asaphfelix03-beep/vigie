"""Capteurs : transforment la télémétrie système en ``FileEvent``.

* ``etw``      — Microsoft-Windows-Kernel-File via ETW (admin requis) : PID exact,
                 voit les écritures (ce que Sysmon ne journalise pas).
* ``watchdog`` — ReadDirectoryChangesW, sans privilège : pas de PID, attribution
                 heuristique en repli.
* ``replay``   — rejoue une trace JSONL (reproductibilité, tests).
"""
