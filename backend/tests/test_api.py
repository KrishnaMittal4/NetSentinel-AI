from fastapi.testclient import TestClient
from app.main import app
client=TestClient(app)
def test_health(): assert client.get('/health').status_code==200
def test_event_ingestion():
    payload={'src_ip':'203.0.113.7','dst_ip':'192.168.1.2','src_port':50000,'dst_port':445,'protocol':'TCP','packet_size':64,'flags':'S','packets_per_second':1000,'bytes_per_second':7000000,'unique_dst_ports':20}
    r=client.post('/api/events',json=payload); assert r.status_code==200; assert r.json()['risk_score']>=0

def test_health_exposes_database_provider():
    data = client.get('/health').json()
    assert 'database' in data
    assert data['database']['provider'] in {'sqlite', 'postgresql', 'oracle', 'other'}
