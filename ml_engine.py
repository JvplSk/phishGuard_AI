"""URL-only feature extraction and trained-model inference for PhishGuard.
The classifier learns patterns from labelled URL examples; it is not a human-like AI.
"""
import ipaddress, math, re
from collections import Counter
from urllib.parse import urlparse

FEATURE_NAMES = [
    'url_length','hostname_length','path_length','query_length','count_dots','count_hyphens',
    'count_at','count_question','count_equal','count_percent','count_digits','digit_ratio',
    'count_subdomains','path_depth','query_params','has_ip','uses_https','has_punycode',
    'has_port','has_fragment','has_www','has_suspicious_word','has_shortener','entropy',
    'hostname_entropy','double_slash_in_path','has_encoded_chars','hostname_has_digit',
    'tld_length','count_underscores'
]
WORDS = ('login','verify','update','secure','account','signin','confirm','bank','password','wallet','recover','unlock','support','billing','payment','auth','invoice')
SHORTENERS = {'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','cutt.ly','is.gd','buff.ly','rebrand.ly'}

def entropy(s):
    if not s: return 0.0
    counts = Counter(s); n = len(s)
    return -sum((v/n)*math.log2(v/n) for v in counts.values())

def extract_features(url):
    raw = str(url).strip()
    normalized = raw if re.match(r'^https?://', raw, re.I) else 'http://' + raw
    p = urlparse(normalized)
    host = (p.hostname or '').lower()
    path, query = p.path or '', p.query or ''
    labels = [x for x in host.split('.') if x]
    try: ipaddress.ip_address(host); has_ip = 1
    except ValueError: has_ip = 0
    try: has_port = int(p.port is not None)
    except ValueError: has_port = 1
    lower = raw.lower()
    digits = sum(c.isdigit() for c in raw)
    return {
      'url_length':len(raw),'hostname_length':len(host),'path_length':len(path),'query_length':len(query),
      'count_dots':raw.count('.'),'count_hyphens':raw.count('-'),'count_at':raw.count('@'),
      'count_question':raw.count('?'),'count_equal':raw.count('='),'count_percent':raw.count('%'),
      'count_digits':digits,'digit_ratio':digits/max(1,len(raw)),'count_subdomains':max(0,len(labels)-2),
      'path_depth':len([x for x in path.split('/') if x]),'query_params':len([x for x in query.split('&') if x]),
      'has_ip':has_ip,'uses_https':int(p.scheme.lower()=='https'),'has_punycode':int(any(x.startswith('xn--') for x in labels)),
      'has_port':has_port,'has_fragment':int(bool(p.fragment)),'has_www':int(host.startswith('www.')),
      'has_suspicious_word':int(any(w in lower for w in WORDS)),
      'has_shortener':int(any(host==s or host.endswith('.'+s) for s in SHORTENERS)),
      'entropy':entropy(raw),'hostname_entropy':entropy(host),'double_slash_in_path':int('//' in path),
      'has_encoded_chars':int(bool(re.search(r'%[0-9a-f]{2}',lower))),'hostname_has_digit':int(any(c.isdigit() for c in host)),
      'tld_length':len(labels[-1]) if labels else 0,'count_underscores':raw.count('_')
    }

def vectorize(url):
    f = extract_features(url)
    return [[f[k] for k in FEATURE_NAMES]], f
