"""piishield: the model only ever sees <EMAIL_1>.

    from piishield import Shield, wrap
    ask = wrap(my_call_fn)              # my_call_fn(messages) -> str
    reply = ask([{"role": "user", "content": "Email maria@example.test"}])
"""
from piishield.audit import EgressLog
from piishield.detect import TYPES, Span
from piishield.policy import Policy
from piishield.restore import StreamRestorer, restore_text
from piishield.shield import Blocked, Finding, Shield, ShieldedReply, wrap
from piishield.vault import Vault

__version__ = "0.1.0"
__all__ = ["Shield", "wrap", "Blocked", "Finding", "ShieldedReply", "Policy", "Vault", "EgressLog",
           "StreamRestorer", "restore_text", "Span", "TYPES"]
