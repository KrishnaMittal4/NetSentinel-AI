from collections import defaultdict, deque
from datetime import datetime
import random, threading, time
from .detector import detector
from .realtime import realtime_hub
from ..core.database import SessionLocal
from ..core.models import NetworkEvent
from ..core.schemas import EventIn

try:
    from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, rdpcap, get_if_list
    SCAPY_AVAILABLE = True
except Exception:
    AsyncSniffer = None
    SCAPY_AVAILABLE = False

class CaptureManager:
    def __init__(self):
        self.running=False
        self.thread=None
        self.sniffer=None
        self.mode='stopped'
        self.interface=None
        self.started_at=None
        self._recent=defaultdict(lambda: deque(maxlen=500))
        self.dns_queries=defaultdict(int)
        self.connections=defaultdict(int)

    def interfaces(self):
        if not SCAPY_AVAILABLE:
            return []
        try: return get_if_list()
        except Exception: return []

    def _save(self, data, meta=None):
        e=EventIn(**data); result=detector.analyze(e); db=SessionLocal()
        try:
            row=NetworkEvent(**e.model_dump(), **result); db.add(row); db.commit(); db.refresh(row)
            payload={'type':'network_event','event':{
                'id':row.id,'timestamp':row.timestamp.isoformat(),'src_ip':row.src_ip,'dst_ip':row.dst_ip,
                'src_port':row.src_port,'dst_port':row.dst_port,'protocol':row.protocol,'packet_size':row.packet_size,
                'packets_per_second':row.packets_per_second,'bytes_per_second':row.bytes_per_second,
                'risk_score':row.risk_score,'severity':row.severity,'label':row.label,'reasons':row.reasons,
                **(meta or {})}}
            realtime_hub.publish(payload)
            return row
        finally: db.close()

    def _demo(self):
        hosts=['192.168.1.10','192.168.1.20','10.0.0.5']; ports=[80,443,53,22,3306,5432,445,3389]
        while self.running and self.mode=='demo':
            suspicious=random.random()<.14
            self._save({'src_ip': random.choice(hosts) if not suspicious else f'203.0.113.{random.randint(1,250)}','dst_ip':'192.168.1.100','src_port':random.randint(1024,65535),'dst_port':random.choice([445,3389,4444]) if suspicious else random.choice(ports),'protocol':'TCP','packet_size':random.randint(64,1500),'flags':'S' if suspicious else 'A','packets_per_second':random.randint(350,1400) if suspicious else random.randint(1,100),'bytes_per_second':random.randint(1000,9000000) if suspicious else random.randint(500,300000),'unique_dst_ports':random.randint(12,40) if suspicious else random.randint(1,4)})
            time.sleep(1)

    def _packet_to_event(self, packet):
        if not SCAPY_AVAILABLE or not (packet.haslayer(IP) or packet.haslayer(IPv6)):
            return None, None
        ip = packet[IP] if packet.haslayer(IP) else packet[IPv6]
        src, dst = str(ip.src), str(ip.dst)
        proto='OTHER'; sport=dport=0; flags=''
        if packet.haslayer(TCP):
            proto='TCP'; sport=int(packet[TCP].sport); dport=int(packet[TCP].dport); flags=str(packet[TCP].flags)
        elif packet.haslayer(UDP):
            proto='UDP'; sport=int(packet[UDP].sport); dport=int(packet[UDP].dport)
        elif packet.haslayer(ICMP): proto='ICMP'
        now=time.time(); key=src; q=self._recent[key]; q.append((now,dport,len(packet)))
        recent=[x for x in q if now-x[0] <= 5]
        pps=len(recent)/5.0
        bps=sum(x[2] for x in recent)/5.0
        unique=max(1,len({x[1] for x in recent if x[1]}))
        meta={}
        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            try:
                qname=packet[DNSQR].qname.decode(errors='ignore').rstrip('.')
                self.dns_queries[qname]+=1; meta['dns_query']=qname
            except Exception: pass
        conn=f'{src}:{sport} -> {dst}:{dport} {proto}'
        self.connections[conn]+=1; meta['connection']=conn
        return {'src_ip':src,'dst_ip':dst,'src_port':sport,'dst_port':dport,'protocol':proto,'packet_size':len(packet),'flags':flags,'packets_per_second':pps,'bytes_per_second':bps,'unique_dst_ports':unique}, meta

    def _handle_packet(self, packet):
        data,meta=self._packet_to_event(packet)
        if data: self._save(data,meta)

    def start(self, mode='demo', interface=None):
        if self.running: return {'running':True,'mode':self.mode,'interface':self.interface}
        self.running=True; self.mode=mode; self.interface=interface; self.started_at=datetime.utcnow()
        if mode=='live':
            if not SCAPY_AVAILABLE:
                self.running=False; self.mode='stopped'; raise RuntimeError('Scapy is not installed')
            try:
                self.sniffer=AsyncSniffer(iface=interface or None, prn=self._handle_packet, store=False)
                self.sniffer.start()
            except Exception as exc:
                self.running=False; self.mode='stopped'; raise RuntimeError(f'Live capture failed: {exc}') from exc
        else:
            self.mode='demo'; self.thread=threading.Thread(target=self._demo,daemon=True); self.thread.start()
        return {'running':True,'mode':self.mode,'interface':self.interface}

    def stop(self):
        if self.sniffer:
            try: self.sniffer.stop()
            except Exception: pass
        self.sniffer=None; self.running=False; self.mode='stopped'; self.interface=None

    def analyze_pcap(self, path, limit=5000):
        if not SCAPY_AVAILABLE: raise RuntimeError('Scapy is not installed')
        packets=rdpcap(str(path)); processed=0; alerts=0
        protocols=defaultdict(int)
        for packet in packets[:limit]:
            data,meta=self._packet_to_event(packet)
            if not data: continue
            row=self._save(data,meta); processed+=1; protocols[data['protocol']]+=1
            if row.risk_score >= .5: alerts+=1
        return {'packets_in_file':len(packets),'processed':processed,'alerts':alerts,'protocols':dict(protocols)}

capture_manager=CaptureManager()
