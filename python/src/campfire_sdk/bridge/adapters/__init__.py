"""Built-in external network adapters (Matrix, XMPP, Discord, IRC)."""

from campfire_sdk.bridge.adapters.discord import DiscordBridgeAdapter
from campfire_sdk.bridge.adapters.irc import IrcBridgeAdapter
from campfire_sdk.bridge.adapters.matrix import MatrixBridgeAdapter
from campfire_sdk.bridge.adapters.xmpp import XmppBridgeAdapter

__all__ = [
    "DiscordBridgeAdapter",
    "IrcBridgeAdapter",
    "MatrixBridgeAdapter",
    "XmppBridgeAdapter",
]
