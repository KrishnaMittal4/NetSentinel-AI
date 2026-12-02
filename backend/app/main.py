from collections import Counter
from pathlib import Path
import tempfile
from fastapi import Depends, FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func
from .core.database import Base, engine, get_db
from .core.models import NetworkEvent
from .core.schemas import EventIn, EventOut
from .services.detector import detector
from .services.capture import capture_manager, SCAPY_AVAILABLE
from .services.realtime import realtime_hub

Base.metadata.create_all(bind=engine)
app=FastAPI(title='NetSentinel AI', version='2.0.0', description='Real-time network monitoring, PCAP analysis and ML-assisted intrusion detection API')
app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_methods=['*'], allow_headers=['*'])

@app.get('/health')
def health(): return {'status':'ok','capture_running':capture_manager.running,'capture_mode':capture_manager.mode,'ml_model_loaded':detector.model is not None,'scapy_available':SCAPY_AVAILABLE}

@app.post('/api/events', response_model=EventOut)
def ingest(e: EventIn, db: Session=Depends(get_db)):
    result=detector.analyze(e); row=NetworkEvent(**e.model_dump(), **result); db.add(row); db.commit(); db.refresh(row); return row

@app.get('/api/events', response_model=list[EventOut])
def events(limit:int=100, db:Session=Depends(get_db)):
    return db.query(NetworkEvent).order_by(NetworkEvent.timestamp.desc()).limit(min(limit,500)).all()

@app.get('/api/alerts', response_model=list[EventOut])
def alerts(limit:int=50, db:Session=Depends(get_db)):
    return db.query(NetworkEvent).filter(NetworkEvent.risk_score>=.5).order_by(NetworkEvent.timestamp.desc()).limit(min(limit,200)).all()

@app.get('/api/stats')
def stats(db:Session=Depends(get_db)):
    total=db.query(func.count(NetworkEvent.id)).scalar() or 0
    alerts=db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.risk_score>=.5).scalar() or 0
    protocols=dict(db.query(NetworkEvent.protocol,func.count(NetworkEvent.id)).group_by(NetworkEvent.protocol).all())
    return {'total_events':total,'alerts':alerts,'alert_rate':round(alerts/total*100,2) if total else 0,'protocols':protocols,'capture_running':capture_manager.running,'capture_mode':capture_manager.mode}

@app.get('/api/analytics')
def analytics(db:Session=Depends(get_db)):
    rows=db.query(NetworkEvent).order_by(NetworkEvent.timestamp.desc()).limit(1000).all()
    top_sources=Counter(x.src_ip for x in rows).most_common(8)
    top_destinations=Counter(x.dst_ip for x in rows).most_common(8)
    top_ports=Counter(x.dst_port for x in rows if x.dst_port).most_common(8)
    severities=Counter(x.severity for x in rows)
    return {'top_sources':top_sources,'top_destinations':top_destinations,'top_destination_ports':top_ports,'severities':dict(severities),'dns_queries':Counter(capture_manager.dns_queries).most_common(10),'top_connections':Counter(capture_manager.connections).most_common(10)}

@app.get('/api/interfaces')
def interfaces(): return {'scapy_available':SCAPY_AVAILABLE,'interfaces':capture_manager.interfaces()}

@app.post('/api/capture/start')
def start_capture(mode:str='demo', interface:str|None=None):
    if mode not in {'demo','live'}: raise HTTPException(400,'mode must be demo or live')
    try: return capture_manager.start(mode=mode,interface=interface)
    except RuntimeError as exc: raise HTTPException(400,str(exc)) from exc

@app.post('/api/capture/stop')
def stop_capture(): capture_manager.stop(); return {'running':False,'mode':'stopped'}

@app.post('/api/pcap/analyze')
async def analyze_pcap(file:UploadFile=File(...)):
    suffix=Path(file.filename or '').suffix.lower()
    if suffix not in {'.pcap','.pcapng','.cap'}: raise HTTPException(400,'Upload a .pcap, .pcapng or .cap file')
    try:
        with tempfile.NamedTemporaryFile(delete=False,suffix=suffix) as tmp:
            tmp.write(await file.read()); path=Path(tmp.name)
        return capture_manager.analyze_pcap(path)
    except RuntimeError as exc: raise HTTPException(400,str(exc)) from exc
    finally:
        try: path.unlink(missing_ok=True)
        except Exception: pass

@app.websocket('/ws/events')
async def websocket_events(websocket:WebSocket):
    await realtime_hub.connect(websocket)
    try:
        await websocket.send_json({'type':'hello','message':'NetSentinel realtime stream connected'})
        while True: await websocket.receive_text()
    except WebSocketDisconnect: realtime_hub.disconnect(websocket)
    except Exception: realtime_hub.disconnect(websocket)
