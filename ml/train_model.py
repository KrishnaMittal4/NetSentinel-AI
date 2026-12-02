from pathlib import Path
import csv, random, joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.model_selection import train_test_split

ROOT=Path(__file__).resolve().parent; DATA=ROOT/'data'/'network_traffic.csv'; MODEL=ROOT/'models'/'intrusion_model.joblib'
HEADER=['src_port','dst_port','packet_size','packets_per_second','bytes_per_second','unique_dst_ports','protocol_code','syn_flag','label']

def generate(n=4000):
    random.seed(42); rows=[]
    for _ in range(n):
        attack=random.random()<.32
        if attack:
            kind=random.choice(['scan','flood','sensitive'])
            if kind=='scan': row=[random.randint(1024,65535),random.randint(1,65535),random.randint(40,900),random.randint(80,450),random.randint(10_000,1_000_000),random.randint(12,80),0,1,1]
            elif kind=='flood': row=[random.randint(1024,65535),random.choice([80,443]),random.randint(40,300),random.randint(500,2500),random.randint(500_000,12_000_000),random.randint(1,5),0,1,1]
            else: row=[random.randint(1024,65535),random.choice([23,445,3389,4444]),random.randint(60,1200),random.randint(50,600),random.randint(20_000,4_000_000),random.randint(1,20),0,random.randint(0,1),1]
        else: row=[random.randint(1024,65535),random.choice([53,80,443,22,3306,5432]),random.randint(60,1500),random.randint(1,180),random.randint(500,800_000),random.randint(1,6),random.choice([0,1,2]),random.randint(0,1),0]
        rows.append(row)
    DATA.parent.mkdir(parents=True,exist_ok=True)
    with DATA.open('w',newline='') as f: w=csv.writer(f); w.writerow(HEADER); w.writerows(rows)

def train():
    if not DATA.exists(): generate()
    with DATA.open() as f:
        r=csv.DictReader(f); rows=list(r)
    X=[[float(x[h]) for h in HEADER[:-1]] for x in rows]; y=[int(x['label']) for x in rows]
    Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
    model=RandomForestClassifier(n_estimators=160,max_depth=12,random_state=42,class_weight='balanced')
    model.fit(Xtr,ytr); pred=model.predict(Xte)
    MODEL.parent.mkdir(parents=True,exist_ok=True); joblib.dump(model,MODEL)
    report=classification_report(yte,pred,digits=4)
    text=f'Accuracy: {accuracy_score(yte,pred):.4f}\nConfusion matrix:\n{confusion_matrix(yte,pred)}\n\n{report}'
    (ROOT/'models'/'metrics.txt').write_text(text); print(text); print('Saved:',MODEL)
if __name__=='__main__': train()
