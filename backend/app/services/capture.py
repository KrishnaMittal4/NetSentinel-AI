import random, threading, time
from .detector import detector
from ..core.database import SessionLocal
from ..core.models import NetworkEvent
from ..core.schemas import EventIn

class CaptureManager:
    def __init__(self): self.running=False; self.thread=None
    def _save(self, data):
        e=EventIn(**data); result=detector.analyze(e); db=SessionLocal()
        try: db.add(NetworkEvent(**e.model_dump(), **result)); db.commit()
        finally: db.close()
    def _demo(self):
        hosts=['192.168.1.10','192.168.1.20','10.0.0.5']; ports=[80,443,53,22,3306,5432,445,3389]
        while self.running:
            suspicious=random.random()<.14
            self._save({'src_ip': random.choice(hosts) if not suspicious else f'203.0.113.{random.randint(1,250)}','dst_ip':'192.168.1.100','src_port':random.randint(1024,65535),'dst_port':random.choice([445,3389,4444]) if suspicious else random.choice(ports),'protocol':'TCP','packet_size':random.randint(64,1500),'flags':'S' if suspicious else 'A','packets_per_second':random.randint(350,1400) if suspicious else random.randint(1,100),'bytes_per_second':random.randint(1000,9000000) if suspicious else random.randint(500,300000),'unique_dst_ports':random.randint(12,40) if suspicious else random.randint(1,4)})
            time.sleep(1)
    def start(self):
        if self.running: return
        self.running=True; self.thread=threading.Thread(target=self._demo, daemon=True); self.thread.start()
    def stop(self): self.running=False

capture_manager=CaptureManager()
