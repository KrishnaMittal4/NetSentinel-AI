from datetime import datetime
from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from .database import Base

class NetworkEvent(Base):
    __tablename__ = 'network_events'
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    src_ip = Column(String(64), index=True)
    dst_ip = Column(String(64), index=True)
    src_port = Column(Integer, default=0)
    dst_port = Column(Integer, default=0, index=True)
    protocol = Column(String(16), index=True)
    packet_size = Column(Integer, default=0)
    flags = Column(String(32), default='')
    packets_per_second = Column(Float, default=0.0)
    bytes_per_second = Column(Float, default=0.0)
    unique_dst_ports = Column(Integer, default=1)
    rule_score = Column(Float, default=0.0)
    ml_score = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0, index=True)
    severity = Column(String(16), default='low', index=True)
    label = Column(String(32), default='normal')
    reasons = Column(Text, default='')
