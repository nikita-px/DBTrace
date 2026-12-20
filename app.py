import streamlit as st, pandas as pd, numpy as np, matplotlib.pyplot as plt, sqlite3, hashlib
from pathlib import Path
from dbtrace.demo_data import create_demo_database
from dbtrace.core import *
from dbtrace.anomaly import analyse, METHODS

st.set_page_config(page_title='DBTrace | Integrity Monitor',page_icon='🛡️',layout='wide')
st.markdown('''<style>
.stApp{background:#0b1220;color:#e5edf7}[data-testid="stSidebar"]{background:#101a2b}.block-container{padding-top:1.4rem;max-width:1500px}
[data-testid="stMetric"]{background:#142238;border:1px solid #29405d;padding:13px;border-radius:12px}
.hero{background:linear-gradient(120deg,#14253c,#12333e);padding:23px;border-radius:15px;border:1px solid #245064}
.hero p{color:#bdd0e2;margin-bottom:0}.stButton>button{border-radius:8px;border:1px solid #2d8f9d}
</style>''',unsafe_allow_html=True)
ROOT=Path(__file__).parent; WORK=ROOT/'workspace'; WORK.mkdir(exist_ok=True); META=str(WORK/'dbtrace_metadata.sqlite'); init_meta(META)
DEMO=str(WORK/'commerce_demo.sqlite')
if 'db_path' not in st.session_state:
    if not Path(DEMO).exists(): create_demo_database(DEMO,orders=5000)
    st.session_state.db_path=DEMO; st.session_state.db_label='DBTrace Commerce Demonstration'
if 'db_label' not in st.session_state: st.session_state.db_label='DBTrace Commerce Demonstration'
if 'active_table' not in st.session_state: st.session_state.active_table='orders'
db=st.session_state.db_path; tables=list_tables(db)
if st.session_state.active_table not in tables and tables: st.session_state.active_table=tables[0]
with st.sidebar:
    st.markdown('## 🛡️ DBTrace'); st.caption('Database Integrity & Anomaly Monitoring'); st.divider()
    page=st.radio('WORKSPACE',['Overview','Database Explorer','Change Detection','Anomaly Analysis','Audit Trail','Integrity Verification','Experiment Centre','Reports'])
    st.divider(); st.markdown('**Active data source**'); st.caption(st.session_state.db_label); st.caption(f'{len(tables)} tables available')
st.markdown('<div class="hero"><span style="color:#75ded1">STATISTICAL DATABASE MONITORING</span><h1 style="margin:4px 0">DBTrace</h1><p>Statistical Analysis and Detection of Database Modification</p></div>',unsafe_allow_html=True)
st.write('')

if page=='Overview':
    st.subheader('Control Center'); st.write('Inspect database structure, compare records against a baseline, compare four anomaly-detection methods, investigate unusual records and verify the audit-event chain.')
    rows=sum(len(read_table(db,t)) for t in tables); b=baseline_df(META); a=audit_df(META)
    c1,c2,c3,c4=st.columns(4); c1.metric('Database tables',len(tables)); c2.metric('Total records',f'{rows:,}'); c3.metric('Saved baselines',len(b)); c4.metric('Audit events',len(a))
    left,right=st.columns(2)
    with left:
        st.info(f"**Active source:** {st.session_state.db_label}\n\n**Database file:** `{Path(db).name}`")
        st.markdown('**Demonstration database**'); st.write('Relational e-commerce dataset with 800 customers, 250 products, 5,000 orders, around 12,500 order items and 5,000 payments.')
        st.caption('First launch creates this dataset locally. It is a demonstration source, not a limitation of the analysis engine.')
    with right:
        st.markdown('**Load your own data**')
        up=st.file_uploader('SQLite database (.db, .sqlite, .sqlite3)',type=['db','sqlite','sqlite3'])
        if up and st.button('Load SQLite database'):
            dest=WORK/('upload_'+hashlib.sha256(up.getvalue()).hexdigest()[:12]+'.sqlite'); dest.write_bytes(up.getvalue())
            if list_tables(str(dest)):
                st.session_state.db_path=str(dest); st.session_state.db_label=up.name; st.session_state.active_table=list_tables(str(dest))[0]; st.rerun()
            else: st.error('No user tables found in this SQLite file.')
        tab=st.file_uploader('Import CSV or Excel as a working table',type=['csv','xlsx','xls'])
        if tab and st.button('Import tabular file'):
            try:
                name,n=import_file(tab,db); st.session_state.active_table=name; st.success(f'Imported {n:,} records into {name}.'); st.rerun()
            except Exception as e: st.error(str(e))
    st.markdown('### Monitoring workflow')
    cols=st.columns(4)
    for c,(n,t,d) in zip(cols,[('01','Select','Choose a table and unique record key'),('02','Baseline','Capture its original state'),('03','Detect','Find exact changes and statistical outliers'),('04','Verify','Review the audit chain and export evidence')]):
        with c: st.markdown(f'**{n} · {t}**'); st.caption(d)
    st.warning('A statistical outlier is a review signal, not proof of fraud. External edits are detected by rescanning against the baseline; only edits made through DBTrace are attributed in its audit log.')

elif page=='Database Explorer':
    st.subheader('Database Explorer')
    if tables:
        t=st.selectbox('Select table',tables); st.session_state.active_table=t; df=read_table(db,t); info=table_info(db,t)
        x,y,z=st.columns(3); x.metric('Rows',f'{len(df):,}'); y.metric('Columns',len(df.columns)); z.metric('Primary key',primary_key(db,t) or 'Not defined')
        st.markdown('#### Schema'); st.dataframe(pd.DataFrame([{'Column':r['name'],'Type':r['type'] or 'UNSPECIFIED','Primary key':'Yes' if r['pk'] else 'No','Nullable':'No' if r['notnull'] else 'Yes'} for r in info]),use_container_width=True,hide_index=True)
        st.markdown('#### Record preview'); st.dataframe(df.head(1000),use_container_width=True,hide_index=True); st.caption('Preview limited to 1,000 rows; baseline comparison processes the full selected table.')
    else: st.warning('No tables found.')

elif page=='Change Detection':
    st.subheader('Baseline & Change Detection')
    if tables:
        t=st.selectbox('Table to monitor',tables,key='diff_t'); names=[r['name'] for r in table_info(db,t)]; pk=primary_key(db,t); key=st.selectbox('Unique record identifier',names,index=names.index(pk) if pk in names else 0,help='Must uniquely identify every row.')
        cur,cols=snapshot(db,t,key); old=get_baseline(META,t,st.session_state.db_label); l,r=st.columns(2)
        with l:
            st.metric('Current records',f'{len(cur):,}')
            if st.button('Capture / replace baseline',type='primary'):
                try: save_baseline(META,st.session_state.db_label,t,key,cur,cols); st.success('Baseline saved.'); st.rerun()
                except Exception as e: st.error(str(e))
        with r:
            if old: st.metric('Baseline records',f"{old['row_count']:,}"); st.caption(f"Captured {old['created_at']} · key {old['key_column']}")
            else: st.info('No baseline exists for this table yet.')
        if old:
            if old['key_column']!=key: st.warning(f"This baseline uses '{old['key_column']}'. Select that key to compare.")
            else:
                changes=compare(json.loads(old['snapshot_json']),cur); st.markdown('### Comparison result')
                m=st.columns(4); m[0].metric('Total differences',len(changes))
                for i,k in enumerate(['INSERTED','DELETED','UPDATED'],1): m[i].metric(k.title(),int((changes.change_type==k).sum()) if len(changes) else 0)
                if len(changes):
                    st.dataframe(changes,use_container_width=True,hide_index=True); st.download_button('Download change report',changes.to_csv(index=False).encode(),f'{t}_changes.csv','text/csv')
                else: st.success('No differences detected. Current records match the saved baseline.')

elif page=='Anomaly Analysis':
    st.subheader('Statistical & Machine-Learning Anomaly Analysis')
    st.write('Compare four different ways of finding unusual records. Select one or more numeric columns; the two statistical methods inspect each column, while DBSCAN and Isolation Forest examine the selected columns together.')
    if tables:
        t=st.selectbox('Select table',tables,key='an_t'); df=read_table(db,t); nums=numeric_columns(db,t)
        if nums:
            default_cols=[c for c in nums if not c.lower().endswith('_id') and c.lower()!='id'][:2] or nums[:min(2,len(nums))]
            selected=st.multiselect('Numeric columns to analyse',nums,default=default_cols,help='Use columns that make sense together, such as total_amount and item_count. Machine-learning methods use all selected columns together.')
            c1,c2,c3=st.columns(3)
            z_threshold=c1.slider('Z-score threshold',1.5,4.0,2.5,.1)
            contamination=c2.slider('Expected anomaly proportion (%)',1,20,5)/100
            eps=c3.slider('DBSCAN neighbourhood size (eps)',0.2,3.0,0.9,.1,help='Smaller values form tighter groups; larger values connect more points.')
            min_samples=st.slider('DBSCAN minimum neighbours',3,30,10)
            if st.button('Analyse selected data',type='primary',disabled=not selected):
                try:
                    results=analyse(df,selected,z_threshold=z_threshold,contamination=contamination,dbscan_eps=eps,dbscan_min_samples=min_samples)
                    view=df.copy()
                    for col in results.columns: view[col]=results[col]
                    # Add baseline context when a compatible baseline exists.
                    pk=primary_key(db,t)
                    baseline=get_baseline(META,t,st.session_state.db_label)
                    if pk and baseline and baseline['key_column']==pk:
                        current_snapshot,_=snapshot(db,t,pk)
                        changes=compare(json.loads(baseline['snapshot_json']),current_snapshot)
                        changed_keys=set(changes['record_key'].tolist()) if len(changes) else set()
                        view['baseline_changed']=df[pk].apply(lambda value: json.dumps(norm(value),sort_keys=True,ensure_ascii=False)).isin(changed_keys)
                        view['changed_and_anomalous']=view['baseline_changed'] & view['combined_flag']
                    else:
                        view['baseline_changed']=False
                        view['changed_and_anomalous']=False
                    st.session_state.anomaly_results=view
                    st.session_state.anomaly_table=t
                except Exception as e: st.error(str(e))
            if 'anomaly_results' in st.session_state and st.session_state.get('anomaly_table')==t:
                result=st.session_state.anomaly_results
                flags=[f'{m}_flag' for m in METHODS]
                metrics=st.columns(5)
                for i,m in enumerate(METHODS): metrics[i].metric(m,int(result[f'{m}_flag'].fillna(False).sum()))
                metrics[4].metric('Combined (2+ votes)',int(result['combined_flag'].sum()))
                st.markdown('#### How to read the comparison')
                st.write('A row is marked by the combined detector when at least two of the four methods flag it. If a compatible baseline exists, DBTrace also marks whether the row changed since that baseline and whether it is both changed and anomalous. This adds modification context; it is not proof of fraud or unauthorised access.')
                st.dataframe(result.loc[result['votes']>0].sort_values(['votes'],ascending=False),use_container_width=True,hide_index=True)
                st.download_button('Download full comparison CSV',result.to_csv(index=False).encode('utf-8'),f'{t}_four_method_analysis.csv','text/csv')
                with st.expander('Why are these four methods included?'):
                    st.markdown('''- **Z-score:** checks how far a value is from its column average, measured in standard deviations.
- **IQR:** checks whether a value falls outside the middle 50% range using quartiles.
- **DBSCAN:** groups nearby records and marks points outside dense groups as noise.
- **Isolation Forest:** repeatedly splits the data; unusual records are often isolated with fewer splits.

Z-score and IQR are useful statistical baselines. DBSCAN and Isolation Forest add two different multi-column machine-learning perspectives. Their outputs can disagree, and that disagreement is part of the comparison.''')
                st.caption('Important: statistical anomalies are review signals. They do not establish whether a database change was authorised. Use the Change Detection and Audit Trail pages for modification evidence.')
        else: st.info('No numeric columns were found in this table.')

elif page=='Audit Trail':
    st.subheader('Controlled Record Modification & Audit Trail'); st.write('Apply a controlled edit to the working copy. DBTrace records the actor, reason, timestamp, previous value, new value and chained hash.')
    if tables:
        t=st.selectbox('Table',tables,key='edit_t'); names=[r['name'] for r in table_info(db,t)]; pk=primary_key(db,t); keycol=st.selectbox('Record identifier',names,index=names.index(pk) if pk in names else 0); df=read_table(db,t)
        if len(df):
            chosen=st.selectbox('Record',df[keycol].dropna().astype(str).tolist()); record=df[df[keycol].astype(str)==chosen].iloc[0]; st.dataframe(pd.DataFrame([record]),use_container_width=True,hide_index=True)
            fields=[x for x in names if x!=keycol]; field=st.selectbox('Field to modify',fields); st.caption(f'Current value: {record[field]}'); new=st.text_input('New value'); actor=st.text_input('Operator / employee ID',value='operator_01'); reason=st.text_input('Reason for modification')
            if st.button('Apply change and write audit event',type='primary'):
                if not reason.strip(): st.error('A reason is required.')
                else:
                    try: old,val=update_record(db,META,t,keycol,record[keycol],field,new,actor,reason); st.success(f'Updated {field}: {old} → {val}. Audit event recorded.'); st.rerun()
                    except Exception as e: st.error(str(e))
    events=audit_df(META); st.markdown('### Recent audit events'); st.dataframe(events.head(100),use_container_width=True,hide_index=True)
    if len(events): st.download_button('Export audit trail',events.to_csv(index=False).encode(),'dbtrace_audit.csv','text/csv')

elif page=='Integrity Verification':
    st.subheader('Audit Chain Integrity Verification'); ok,msg=verify(META)
    if ok: st.success('✓ '+msg)
    else: st.error('✕ '+msg)
    st.write('Each event stores the SHA-256 hash of its contents and the preceding event hash. Verification recalculates the hashes and checks the links.')
    st.code('event_hash = SHA256(event_data + previous_event_hash)')
    st.warning('Tamper-evident does not mean immutable. A privileged user who can rewrite the metadata database could rebuild the chain. Stronger protection requires external signed checkpoints, backups and access controls.')
    st.markdown('### Baseline inventory'); st.dataframe(baseline_df(META),use_container_width=True,hide_index=True)

elif page=='Experiment Centre':
    st.subheader('Controlled Comparative Experiment')
    st.write('This experiment creates a reproducible dataset with known normal records and deliberately injected unusual records. DBTrace then compares all four methods and a combined voting rule against the known labels.')
    st.info('This is a controlled demonstration, not a result from a real organisation. Change the settings and repeat the experiment; report the measured results rather than assuming one method will win.')
    a,b,c=st.columns(3); n=a.number_input('Number of records',100,10000,1000,100); pct=b.slider('Injected anomaly rate (%)',1,20,5); seed=c.number_input('Random seed',0,999999,17)
    eps=st.slider('DBSCAN eps for experiment',0.2,3.0,0.9,.1); min_samples=st.slider('DBSCAN minimum samples',3,30,10)
    if st.button('Run all four methods',type='primary'):
        rng=np.random.default_rng(int(seed))
        # Normal e-commerce-like records with two related attributes.
        amount=rng.normal(2000,400,int(n)).clip(100,5000)
        quantity=rng.poisson(2.5,int(n)).astype(float).clip(1,8)
        truth=np.zeros(int(n),dtype=bool)
        ids=rng.choice(int(n),max(1,int(n)*pct//100),replace=False)
        # Inject both extreme values and unusual multi-column combinations.
        for j,idx in enumerate(ids):
            if j%2==0:
                amount[idx]=rng.choice([1,1])*rng.uniform(12000,30000)
                quantity[idx]=rng.integers(20,100)
            else:
                amount[idx]=rng.uniform(100,500)
                quantity[idx]=rng.integers(30,100)
        truth[ids]=True
        sample=pd.DataFrame({'order_amount':amount,'item_quantity':quantity})
        try:
            res=analyse(sample,['order_amount','item_quantity'],z_threshold=2.5,contamination=pct/100,dbscan_eps=eps,dbscan_min_samples=min_samples)
            rows=[]
            prediction_map={m:res[f'{m}_flag'].fillna(False).to_numpy(dtype=bool) for m in METHODS}
            prediction_map['Combined (2+ votes)']=res['combined_flag'].to_numpy(dtype=bool)
            for method,pred in prediction_map.items():
                tp=int((pred&truth).sum()); fp=int((pred&~truth).sum()); tn=int((~pred&~truth).sum()); fn=int((~pred&truth).sum())
                precision=tp/(tp+fp) if tp+fp else 0.0; recall=tp/(tp+fn) if tp+fn else 0.0
                f1=2*precision*recall/(precision+recall) if precision+recall else 0.0; accuracy=(tp+tn)/len(truth)
                rows.append({'method':method,'TP':tp,'FP':fp,'TN':tn,'FN':fn,'Precision':precision,'Recall':recall,'F1-score':f1,'Accuracy':accuracy})
                with sqlite3.connect(META) as con:
                    con.execute('INSERT INTO experiments(run_time,method,threshold,tp,fp,tn,fn,precision,recall,f1,accuracy) VALUES(datetime(\'now\'),?,?,?,?,?,?,?,?,?,?)',(method,'controlled synthetic experiment',tp,fp,tn,fn,precision,recall,f1,accuracy))
            st.session_state.comparison_experiment=pd.DataFrame(rows)
            st.session_state.experiment_data=sample.assign(actual_anomaly=truth).join(res)
        except Exception as e: st.error(f'Experiment could not run: {e}')
    if 'comparison_experiment' in st.session_state:
        metrics=st.session_state.comparison_experiment
        st.markdown('#### Results for this run')
        st.dataframe(metrics.style.format({c:'{:.3f}' for c in ['Precision','Recall','F1-score','Accuracy']}),use_container_width=True,hide_index=True)
        st.download_button('Download experiment results CSV',metrics.to_csv(index=False).encode('utf-8'),'dbtrace_comparative_experiment.csv','text/csv')
        st.markdown('#### Confusion matrix – select a method')
        chosen=st.selectbox('Method',metrics['method'].tolist(),key='cm_method'); r=metrics[metrics.method==chosen].iloc[0]
        st.dataframe(pd.DataFrame([[r.TN,r.FP],[r.FN,r.TP]],index=['Actual normal','Actual anomaly'],columns=['Predicted normal','Predicted anomaly']),use_container_width=True)
        st.caption('TP = injected anomaly correctly flagged; FP = normal record incorrectly flagged; TN = normal record correctly left unflagged; FN = injected anomaly missed.')
        st.warning('The generated data and scores are illustrative experimental evidence for this prototype. Repeat the experiment with several random seeds and realistic datasets; compare average metrics and variation before drawing research conclusions.')

elif page=='Reports':
    st.subheader('Reports & Exports'); b=baseline_df(META); a=audit_df(META)
    st.markdown('### Baseline inventory'); st.dataframe(b,use_container_width=True,hide_index=True)
    if len(b): st.download_button('Download baseline inventory',b.to_csv(index=False).encode(),'dbtrace_baselines.csv','text/csv')
    st.markdown('### Audit history'); st.dataframe(a,use_container_width=True,hide_index=True)
    if len(a): st.download_button('Download audit history',a.to_csv(index=False).encode(),'dbtrace_audit.csv','text/csv')
    with sqlite3.connect(META) as con: ex=pd.read_sql_query('SELECT * FROM experiments ORDER BY id DESC',con)
    st.markdown('### Experiment history'); st.dataframe(ex,use_container_width=True,hide_index=True)
    if len(ex): st.download_button('Download experiment results',ex.to_csv(index=False).encode(),'dbtrace_experiments.csv','text/csv')
