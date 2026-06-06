from dataclasses import dataclass
from datetime import datetime

@dataclass
class Alert:
    id: int
    level: str
    message: str
    timestamp: datetime
    attack_id: int = None
