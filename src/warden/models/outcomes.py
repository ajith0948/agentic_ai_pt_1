"""The one status vocabulary shared by all three detection methods and their combined result
(WARDEN -- Complete the Three Core Detection Methods, section 7).

Every method -- rule-based, multi-agent, ML -- and the combined result reports its outcome as one
of these five values, never a bespoke per-method string. ``not_detected`` means the method ran to
completion and concluded there was nothing malicious; it is a real, positive conclusion, not a
default and not proof of benign. ``error`` means the method itself failed to run to completion
(a crash, a refused/timed-out tool call it could not route around, a missing model) -- it must
never collapse into ``not_detected``, since a method that never finished has not actually found
nothing. ``not_run`` means the method was never attempted for this case (for example, no ML model
has been trained yet). ``human_verification_required`` is reserved for the case where the pipeline
itself routes to a human rather than reaching an automated verdict (ARCHITECTURE Sec 5.4) -- it is a
distinct outcome, not a flavour of ``error``.
"""

from __future__ import annotations

from typing import Literal

MethodOutcome = Literal[
    "detected", "not_detected", "error", "not_run", "human_verification_required"
]
