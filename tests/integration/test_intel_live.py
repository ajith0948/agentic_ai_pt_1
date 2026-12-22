"""A real VirusTotal lookup (TASKS T5.4 "done when"). It hits the public API, so it is `live`
and skipped in CI. It also skips when no key is configured, so a missing key never fails it.

The key comes from Settings, which reads the developer's `.env`. The key is never printed.
"""

from __future__ import annotations

import pytest

from warden.settings import get_settings
from warden.tools.intel.virustotal import VirusTotalClient

# The EICAR test file: every VirusTotal engine flags it, so a known-bad hash must come back flagged.
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

_KEY = get_settings().vt_api_key


@pytest.mark.live
@pytest.mark.skipif(_KEY is None, reason="VT_API_KEY is not set")
def test_virustotal_flags_the_eicar_test_file() -> None:
    assert _KEY is not None
    with VirusTotalClient(_KEY.get_secret_value()) as client:
        result = client.file(EICAR_SHA256)
    assert result.found
    assert result.malicious > 0
