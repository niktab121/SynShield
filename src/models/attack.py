from dataclasses import dataclass
from datetime import datetime

@dataclass
class Attack:
    id: int
    attacker_ip: str
    victim_ip: str
    victim_port: int
    syn_count: int
    ack_count: int
    syn_ack_ratio: float
    timestamp: datetime
    status: str
    detection_time: float = 0.0
    mitigation_time: float = 0.0
    service_name: str = "Unknown"
