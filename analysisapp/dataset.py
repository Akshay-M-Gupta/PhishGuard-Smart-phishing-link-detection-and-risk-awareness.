import random
from urllib.parse import urlsplit
import ipaddress
FEATURE_NAMES=['length','host_labels','digits','hyphens','query_length','https','ip_host']
def extract(text):
    if not isinstance(text,str) or not text or len(text)>2048 or any(c.isspace() for c in text):
        raise ValueError('Enter a complete HTTP or HTTPS URL, without spaces (up to 2048 characters).')
    try:
        parts=urlsplit(text)
        host=parts.hostname
        _=parts.port
        if parts.scheme not in ('http','https') or not host or parts.username is not None or parts.password is not None:
            raise ValueError()
        try: ipaddress.ip_address(host); ip=1
        except ValueError: ip=0
    except (ValueError,UnicodeError):
        raise ValueError('Enter a valid HTTP or HTTPS URL without embedded credentials.')
    return [len(text),len(host.split('.')),sum(c.isdigit() for c in text),text.count('-'),len(parts.query),int(parts.scheme=='https'),ip]
def generate(n=1200,seed=42):
    r=random.Random(seed); rows=[]; labels=[]
    for _ in range(n):
        # Abstract feature vectors only: no live URLs or browsing.
        length=r.randint(20,160); labels_count=r.randint(2,6); digits=r.randint(0,16); hyphens=r.randint(0,7)
        query=r.randint(0,min(75,length-15)); https=r.randint(0,1); ip=int(r.random()<.12)
        row=[length,labels_count,digits,hyphens,query,https,ip]
        z=-3.2+.016*length+.18*labels_count+.08*digits+.14*hyphens+.008*query-.8*https+1.15*ip
        prob=1/(1+__import__('math').exp(-z))
        rows.append(row);labels.append(int(r.random()<prob))
    return rows,labels
