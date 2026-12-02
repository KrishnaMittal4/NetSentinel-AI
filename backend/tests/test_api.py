from fastapi.testclient import TestClient
from app.main import app
client=TestClient(app)
def test_health():
    r=client.get('/health'); assert r.status_code==200; assert 'scapy_available' in r.json()
def test_event_ingestion():
    payload={'src_ip':'203.0.113.7','dst_ip':'192.168.1.2','src_port':50000,'dst_port':445,'protocol':'TCP','packet_size':64,'flags':'S','packets_per_second':1000,'bytes_per_second':7000000,'unique_dst_ports':20}
    r=client.post('/api/events',json=payload); assert r.status_code==200; assert r.json()['risk_score']>=0
def test_interfaces(): assert client.get('/api/interfaces').status_code==200
def test_analytics(): assert client.get('/api/analytics').status_code==200
def test_demo_capture():
    r=client.post('/api/capture/start?mode=demo'); assert r.status_code==200
    assert r.json()['mode']=='demo'
    assert client.post('/api/capture/stop').status_code==200
