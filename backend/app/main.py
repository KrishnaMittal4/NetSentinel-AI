from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func
from .core.database import Base, engine, get_db, database_status
from .core.models import NetworkEvent
from .core.schemas import EventIn, EventOut
from .services.detector import detector
from .services.capture import capture_manager

Base.metadata.create_all(bind=engine)
app=FastAPI(title='NetSentinel AI', version='1.0.0', description='Network monitoring and ML-assisted intrusion detection API')
app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_methods=['*'], allow_headers=['*'])

@app.get('/health')
def health(): return {'status':'ok','capture_running':capture_manager.running,'ml_model_loaded':detector.model is not None,'database':database_status()}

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
    return {'total_events':total,'alerts':alerts,'alert_rate':round(alerts/total*100,2) if total else 0,'protocols':protocols,'capture_running':capture_manager.running}

@app.post('/api/capture/start')
def start_capture(): capture_manager.start(); return {'running':True,'mode':'safe-demo'}
@app.post('/api/capture/stop')
def stop_capture(): capture_manager.stop(); return {'running':False}
