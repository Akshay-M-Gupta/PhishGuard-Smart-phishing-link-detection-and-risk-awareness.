from functools import lru_cache
from sklearn.model_selection import train_test_split
from sklearn.dummy import DummyClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from .dataset import generate, FEATURE_NAMES
@lru_cache(maxsize=1)
def study():
    rows, labels = generate()
    # Independent test partition; select candidate model using validation only.
    X_train, X_hold, y_train, y_hold = train_test_split(rows,labels,test_size=.4,random_state=42,stratify=labels)
    X_val,X_test,y_val,y_test = train_test_split(X_hold,y_hold,test_size=.5,random_state=42,stratify=y_hold)
    methods = {'Majority baseline':DummyClassifier(strategy='most_frequent'), 'Logistic regression':make_pipeline(StandardScaler(),LogisticRegression(max_iter=1000,random_state=42)), 'Random forest':RandomForestClassifier(n_estimators=60,max_depth=7,random_state=42,n_jobs=1)}
    for m in methods.values(): m.fit(X_train,y_train)
    winner=max(methods,key=lambda k:f1_score(y_val,methods[k].predict(X_val),zero_division=0))
    scores=[]
    for name,m in methods.items():
        val=m.predict(X_val);pred=m.predict(X_test)
        scores.append({'name':name,'validation':round(f1_score(y_val,val,zero_division=0),3),'accuracy':round(accuracy_score(y_test,pred),3),'precision':round(precision_score(y_test,pred,zero_division=0),3),'recall':round(recall_score(y_test,pred,zero_division=0),3),'f1':round(f1_score(y_test,pred,zero_division=0),3)})
    model=methods[winner]
    model.fit(X_train+X_val,y_train+y_val)
    return model,winner,scores,{'train':len(y_train),'validation':len(y_val),'test':len(y_test),'total':len(labels)}
def predict(features):
    model,name,_,_=study()
    score=float(model.predict_proba([features])[0][list(model.classes_).index(1)])
    return {'score':round(score*100),'label':int(model.predict([features])[0]),'model':name}
