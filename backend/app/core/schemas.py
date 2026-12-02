from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field

class EventIn(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int = Field(0, ge=0, le=65535)
    dst_port: int = Field(0, ge=0, le=65535)
    protocol: str = 'TCP'
    packet_size: int = Field(0, ge=0)
    flags: str = ''
    packets_per_second: float = 0
    bytes_per_second: float = 0
    unique_dst_ports: int = 1

class EventOut(EventIn):
    model_config = ConfigDict(from_attributes=True)
    id: int
    timestamp: datetime
    rule_score: float
    ml_score: float
    risk_score: float
    severity: str
    label: str
    reasons: str
