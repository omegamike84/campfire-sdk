from __future__ import annotations

import inspect

from campfire_sdk.client import CampfireClient


def test_python_client_has_pqxdh_responder_hook() -> None:
    c = CampfireClient("https://example.invalid")
    assert hasattr(c, "set_pqxdh_responder")
    assert c._pqxdh_responder is None

    def handler(ch_id: str, init_meta: dict) -> None:
        return None

    c.set_pqxdh_responder(handler)
    assert c._pqxdh_responder is handler
    assert "pqxdh_init" in inspect.getsource(CampfireClient.decrypt_message_payload)
