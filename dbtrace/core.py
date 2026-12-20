import sqlite3,json,hashlib,datetime
from pathlib import Path
import pandas as pd, numpy as np

def q(n): return '"'+str(n).replace('"','""')+'"'
def connect(p):
    c=sqlite3.connect(p,timeout=20); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c
def list_tables(p):
    with connect(p) as c: rows=c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    return [r['name'] for r in rows if not r['name'].startswith('sqlite_')]
def table_info(p,t):
    with connect(p) as c: return [dict(r) for r in c.execute(f'PRAGMA table_info({q(t)})').fetchall()]
def primary_key(p,t):
    cols=table_info(p,t); keys=[x['name'] for x in sorted(cols,key=lambda x:x['pk']) if x['pk']]
    return keys[0] if len(keys)==1 else None
def read_table(p,t,limit=None):
    sql=f'SELECT * FROM {q(t)}'+(f' LIMIT {int(limit)}' if limit else '')
    with connect(p) as c: return pd.read_sql_query(sql,c)
def norm(v):
    if pd.isna(v): return None
    return v.item() if hasattr(v,'item') else v
def snapshot(p,t,key):
    with connect(p) as c:
        rows=c.execute(f'SELECT * FROM {q(t)}').fetchall(); cols=[x['name'] for x in c.execute(f'PRAGMA table_info({q(t)})').fetchall()]
    out={}
    for r in rows:
        d={x:norm(r[x]) for x in cols}; k=json.dumps(d.get(key),sort_keys=True,ensure_ascii=False)
        if k in out: raise ValueError(f"'{key}' is not unique; choose a unique key column")
        out[k]=d
    return out,cols
def init_meta(p):
    with sqlite3.connect(p) as c: c.executescript('''CREATE TABLE IF NOT EXISTS baselines(id INTEGER PRIMARY KEY,db_label TEXT,table_name TEXT,key_column TEXT,created_at TEXT,row_count INTEGER,columns_json TEXT,snapshot_json TEXT);
    CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY,event_time TEXT,actor TEXT,table_name TEXT,record_key TEXT,field_name TEXT,old_value TEXT,new_value TEXT,reason TEXT,previous_hash TEXT,event_hash TEXT);
    CREATE TABLE IF NOT EXISTS experiments(id INTEGER PRIMARY KEY,run_time TEXT,method TEXT,threshold TEXT,tp INTEGER,fp INTEGER,tn INTEGER,fn INTEGER,precision REAL,recall REAL,f1 REAL,accuracy REAL);''')
def save_baseline(meta,label,t,key,snap,cols):
    now=datetime.datetime.now().isoformat(timespec='seconds')
    with sqlite3.connect(meta) as c: c.execute('INSERT INTO baselines(db_label,table_name,key_column,created_at,row_count,columns_json,snapshot_json) VALUES(?,?,?,?,?,?,?)',(label,t,key,now,len(snap),json.dumps(cols),json.dumps(snap,ensure_ascii=False)))
def get_baseline(meta,t,label):
    with sqlite3.connect(meta) as c:
        c.row_factory=sqlite3.Row; r=c.execute('SELECT * FROM baselines WHERE table_name=? AND db_label=? ORDER BY id DESC LIMIT 1',(t,label)).fetchone()
    return dict(r) if r else None
def compare(b,c):
    out=[]; bk,ck=set(b),set(c)
    for k in bk-ck: out.append({'change_type':'DELETED','record_key':k,'field':'—','old_value':json.dumps(b[k]),'new_value':'—'})
    for k in ck-bk: out.append({'change_type':'INSERTED','record_key':k,'field':'—','old_value':'—','new_value':json.dumps(c[k])})
    for k in bk&ck:
        for col in b[k]:
            if b[k].get(col)!=c[k].get(col): out.append({'change_type':'UPDATED','record_key':k,'field':col,'old_value':str(b[k].get(col)),'new_value':str(c[k].get(col))})
    return pd.DataFrame(out,columns=['change_type','record_key','field','old_value','new_value'])
def digest(d): return hashlib.sha256(json.dumps(d,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
def append_audit(meta,actor,t,key,field,old,new,reason):
    now=datetime.datetime.now().isoformat(timespec='seconds')
    with sqlite3.connect(meta) as c:
        r=c.execute('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1').fetchone(); prev=r[0] if r else 'GENESIS'
        p={'event_time':now,'actor':actor,'table_name':t,'record_key':str(key),'field_name':field,'old_value':str(old),'new_value':str(new),'reason':reason,'previous_hash':prev}; h=digest(p)
        c.execute('INSERT INTO audit_events(event_time,actor,table_name,record_key,field_name,old_value,new_value,reason,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?,?,?,?)',(now,actor,t,str(key),field,str(old),str(new),reason,prev,h))
def verify(meta):
    with sqlite3.connect(meta) as c: rows=c.execute('SELECT event_time,actor,table_name,record_key,field_name,old_value,new_value,reason,previous_hash,event_hash FROM audit_events ORDER BY id').fetchall()
    prev='GENESIS'
    for i,r in enumerate(rows,1):
        p={'event_time':r[0],'actor':r[1],'table_name':r[2],'record_key':r[3],'field_name':r[4],'old_value':r[5],'new_value':r[6],'reason':r[7],'previous_hash':prev}
        if r[8]!=prev or digest(p)!=r[9]: return False,f'Chain verification failed at event #{i}'
        prev=r[9]
    return True,f'Verified {len(rows)} audit events.'
def audit_df(meta):
    with sqlite3.connect(meta) as c: return pd.read_sql_query('SELECT id,event_time,actor,table_name,record_key,field_name,old_value,new_value,reason,event_hash FROM audit_events ORDER BY id DESC',c)
def baseline_df(meta):
    with sqlite3.connect(meta) as c: return pd.read_sql_query('SELECT id,db_label,table_name,key_column,created_at,row_count FROM baselines ORDER BY id DESC',c)
def update_record(db,meta,t,keycol,keyval,field,new,actor,reason):
    info={x['name']:x for x in table_info(db,t)}
    if field not in info or field==keycol: raise ValueError('Choose a valid non-key field')
    # Pandas can return numpy.int64/numpy.float64 values. sqlite3 may bind
    # numpy integers as BLOBs, which do not match SQLite INTEGER keys.
    if hasattr(keyval, 'item'):
        keyval = keyval.item()
    if isinstance(keyval, (bytearray, memoryview)):
        keyval = bytes(keyval)
    typ=(info[field]['type'] or '').upper()
    try:
        value=int(new) if 'INT' in typ else float(new) if any(x in typ for x in ('REAL','FLOA','DOUB','NUM')) else str(new)
    except:
        raise ValueError(f'Value is invalid for column type {typ}')
    with connect(db) as c:
        row=c.execute(f'SELECT {q(field)} FROM {q(t)} WHERE {q(keycol)}=?',(keyval,)).fetchone()
        if row is None:
            raise ValueError(f'Record not found: {keycol}={keyval!r}. Check that the selected record identifier is unique and still exists.')
        old=row[0]
        c.execute(f'UPDATE {q(t)} SET {q(field)}=? WHERE {q(keycol)}=?',(value,keyval))
        if c.total_changes == 0:
            raise ValueError('The database did not update the selected record.')
    append_audit(meta,actor,t,keyval,field,old,value,reason)
    return old,value
def numeric_columns(p,t): return [x['name'] for x in table_info(p,t) if any(y in (x['type'] or '').upper() for y in ('INT','REAL','FLOA','DOUB','NUM'))]
def detect(df,col,method,threshold=2.5):
    s=pd.to_numeric(df[col],errors='coerce'); v=s.dropna()
    if len(v)<4: return pd.DataFrame(),'At least four numeric values are required'
    if method=='Z-score':
        sd=v.std(ddof=0); z=(v-v.mean())/sd if sd else v*0; mask=z.abs()>=threshold; out=df.loc[mask.index[mask]].copy(); out['anomaly_score']=z.loc[mask].abs().values; out['anomaly_reason']=f'|Z| >= {threshold}'
    else:
        q1,q3=v.quantile(.25),v.quantile(.75); i=q3-q1; lo,hi=q1-1.5*i,q3+1.5*i; mask=(v<lo)|(v>hi); out=df.loc[mask.index[mask]].copy(); out['anomaly_score']=np.where(v.loc[mask].values<lo,lo-v.loc[mask].values,v.loc[mask].values-hi); out['anomaly_reason']=f'Outside IQR fences [{lo:.2f}, {hi:.2f}]'
    return out,None
def import_file(upload,db,sheet=0):
    df=pd.read_csv(upload) if upload.name.lower().endswith('.csv') else pd.read_excel(upload,sheet_name=sheet)
    if df.empty: raise ValueError('File has no data rows')
    df.columns=[str(x).strip().replace(' ','_') for x in df.columns]; name=Path(upload.name).stem.lower().replace(' ','_'); name=''.join(x for x in name if x.isalnum() or x=='_')[:40] or 'imported_data'
    with sqlite3.connect(db) as c: df.to_sql(name,c,if_exists='replace',index=False)
    return name,len(df)
