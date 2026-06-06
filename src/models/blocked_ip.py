from dataclasses import dataclass
from datetime import datetime

@dataclass
class BlockedIP:
    id: int
    ip_address: str
    blocked_at: datetime
    unblock_at: datetime
    status: str
    attack_id: int = None
