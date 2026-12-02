from collections import defaultdict, deque
from pathlib import Path
import ipaddress, joblib, time

SUSPICIOUS_PORTS = {21, 23, 445, 3389, 4444, 5555}
FEATURES = ['src_port','dst_port','packet_size','packets_per_second','bytes_per_second','unique_dst_ports','protocol_code','syn_flag']

class Detector:
    def __init__(self):
        self.history = defaultdict(lambda: deque(maxlen=200))
        model_path = Path(__file__).resolve().parents[3] / 'ml' / 'models' / 'intrusion_model.joblib'
        self.model = joblib.load(model_path) if model_path.exists() else None

    @staticmethod
    def _private(ip):
        try: return ipaddress.ip_address(ip).is_private
        except ValueError: return False

    @staticmethod
    def features(e):
        proto = {'TCP': 0, 'UDP': 1, 'ICMP': 2}.get(e.protocol.upper(), 3)
        return [e.src_port,e.dst_port,e.packet_size,e.packets_per_second,e.bytes_per_second,e.unique_dst_ports,proto,1 if 'S' in e.flags.upper() else 0]

    def analyze(self, e):
        reasons, score = [], 0.0
        now = time.time(); q = self.history[e.src_ip]; q.append((now, e.dst_port))
        recent = [(t,p) for t,p in q if now-t <= 10]
        distinct = len({p for _,p in recent})
        if e.dst_port in SUSPICIOUS_PORTS:
            score += .25; reasons.append(f'sensitive/suspicious destination port {e.dst_port}')
        if distinct >= 12 or e.unique_dst_ports >= 12:
            score += .45; reasons.append('possible port scan: many destination ports')
        if e.packets_per_second >= 800:
            score += .35; reasons.append('unusually high packet rate')
        if e.bytes_per_second >= 5_000_000:
            score += .25; reasons.append('unusually high bandwidth rate')
        if e.protocol.upper() == 'TCP' and 'S' in e.flags.upper() and e.packets_per_second >= 300:
            score += .35; reasons.append('possible SYN flood pattern')
        if not self._private(e.src_ip) and self._private(e.dst_ip) and e.dst_port in SUSPICIOUS_PORTS:
            score += .15; reasons.append('external source targeting internal sensitive service')
        rule = min(score, 1.0)
        ml = 0.0
        if self.model:
            try: ml = float(self.model.predict_proba([self.features(e)])[0][1])
            except Exception: pass
        risk = min(.55 * rule + .45 * ml, 1.0)
        severity = 'critical' if risk >= .8 else 'high' if risk >= .6 else 'medium' if risk >= .35 else 'low'
        return {'rule_score':round(rule,4),'ml_score':round(ml,4),'risk_score':round(risk,4),'severity':severity,'label':'suspicious' if risk >= .5 else 'normal','reasons':'; '.join(reasons) or 'no rule-based anomaly detected'}

detector = Detector()
