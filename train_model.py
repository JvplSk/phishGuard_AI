"""Train PhishGuard Random Forest from a labelled CSV containing URL and label columns.
Accepted label convention by default: 1=phishing, 0=legitimate. Use --label-map if needed.
"""
import argparse, json
from pathlib import Path
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, VotingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report, roc_auc_score
from joblib import dump
from ml_engine import FEATURE_NAMES, extract_features

p=argparse.ArgumentParser()
p.add_argument('--csv',required=True,help='CSV with URL and label columns')
p.add_argument('--url-column',default='URL')
p.add_argument('--label-column',default='label')
p.add_argument('--phishing-label',default='0',
                help='Original CSV value representing phishing (PhiUSIIL uses 0=phishing, 1=legitimate)')
p.add_argument('--test-size',type=float,default=.20)
p.add_argument('--seed',type=int,default=42)
a=p.parse_args()
df=pd.read_csv(a.csv)
if a.url_column not in df or a.label_column not in df:
    raise SystemExit(f"CSV must contain columns '{a.url_column}' and '{a.label_column}'. Found: {list(df.columns)}")
df=df[[a.url_column,a.label_column]].dropna().drop_duplicates()
df[a.url_column]=df[a.url_column].astype(str).str.strip()
df=df[df[a.url_column].str.len().between(4,2048)]
# Convert the source dataset's label convention into a consistent target:
# y=1 always means PHISHING inside the trained model.
phish=str(a.phishing_label).lower()
y=(df[a.label_column].astype(str).str.lower()==phish).astype(int)
if y.nunique()!=2: raise SystemExit('Need both phishing and legitimate labels. Check --phishing-label.')
X=pd.DataFrame([extract_features(u) for u in df[a.url_column]],columns=FEATURE_NAMES)
X_train,X_test,y_train,y_test=train_test_split(X,y,test_size=a.test_size,random_state=a.seed,stratify=y)
rf=RandomForestClassifier(n_estimators=500,max_features='sqrt',min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=-1,random_state=a.seed)
et=ExtraTreesClassifier(n_estimators=300,max_features='sqrt',min_samples_leaf=2,class_weight='balanced',n_jobs=-1,random_state=a.seed)
model=VotingClassifier([('random_forest',rf),('extra_trees',et)],voting='soft',weights=[2,1],n_jobs=-1)
model.fit(X_train,y_train)
proba=model.predict_proba(X_test)[:,1]
pred=(proba>=.5).astype(int)
metrics={'rows_used':int(len(df)),'train_rows':int(len(X_train)),'test_rows':int(len(X_test)),
 'accuracy':float(accuracy_score(y_test,pred)),'precision_phishing':float(precision_score(y_test,pred,zero_division=0)),
 'recall_phishing':float(recall_score(y_test,pred,zero_division=0)),'f1_phishing':float(f1_score(y_test,pred,zero_division=0)),
 'roc_auc':float(roc_auc_score(y_test,proba)),'confusion_matrix_labels':[0,1],
 'confusion_matrix':confusion_matrix(y_test,pred).tolist(),
 'classification_report':classification_report(y_test,pred,target_names=['legitimate','phishing'],output_dict=True,zero_division=0),
 'features':FEATURE_NAMES,'positive_label':'phishing','source_phishing_label':str(a.phishing_label),'source_legitimate_label':('1' if str(a.phishing_label) == '0' else '0')}
Path('models').mkdir(exist_ok=True)
dump({'model':model,'features':FEATURE_NAMES,'metrics':metrics,'threshold':.5},'models/phishguard_model.joblib')
Path('models/evaluation.json').write_text(json.dumps(metrics,indent=2))
print("Label mapping: source value", a.phishing_label, "= PHISHING; the other value = LEGITIMATE")
print(json.dumps({k:v for k,v in metrics.items() if k not in ('classification_report','features')},indent=2))
print('\nSaved models/phishguard_model.joblib and models/evaluation.json')
