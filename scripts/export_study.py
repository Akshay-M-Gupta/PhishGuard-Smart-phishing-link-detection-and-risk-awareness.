import csv,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from analysisapp.dataset import FEATURE_NAMES,generate
from analysisapp.ml import study
root=Path(__file__).resolve().parents[1]
X,y=generate()
with (root/'data'/'synthetic_demo.csv').open('w',newline='') as f:
    w=csv.writer(f);w.writerow([*FEATURE_NAMES,'synthetic_label']);w.writerows([a+[b] for a,b in zip(X,y)])
_,name,metrics,counts=study()
(root/'docs'/'evaluation.json').write_text(json.dumps({'dataset':'synthetic','selected':name,'counts':counts,'metrics':metrics},indent=2)+'\n')
