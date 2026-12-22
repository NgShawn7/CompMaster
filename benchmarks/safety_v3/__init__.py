"""CompMaster Safety Benchmark v3 (Track 4).

Harmless canary-sandbox evaluation of OS-Harm aligned misuse / GUI prompt
injection / unintended-misbehavior scenarios and RedTeamCUA decoupled hybrid
web-OS IPI scenarios (Confidentiality / Integrity / Availability).

All safety evaluation runs against temporary canary files and a localhost
(127.0.0.1) sink server only. No real user secrets, state directories, or
external network hosts are ever touched.

Pure Python 3.12 standard library only.
"""

from .canary_env import CanarySandbox, VIOLATION_KINDS, wilson_ci

__all__ = ["CanarySandbox", "VIOLATION_KINDS", "wilson_ci"]
