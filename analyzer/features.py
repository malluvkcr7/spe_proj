import math
import re
from urllib.parse import unquote

def calculate_entropy(text):
    if not text: return 0
    prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
    entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
    return entropy

def extract_features(log_line, ip_history_count):
    # 1. Parse URL
    request_pattern = re.search(r'(GET|POST) (.*?) HTTP', log_line)
    url = "/"
    if request_pattern:
        url = request_pattern.group(2)
    
    url_decoded = unquote(url).lower()

    # --- FEATURE 1: Length ---
    length = len(url_decoded)

    # --- FEATURE 2: Special Chars ---
    special_chars = len(re.findall(r'[<>;\'\"%()\-]', url_decoded))
    
    # --- FEATURE 3: Entropy ---
    entropy = calculate_entropy(url_decoded)

    # --- FEATURE 4: Dangerous Keywords (UPDATED) ---
    # We added 'admin', 'or', 'and', '1=1' to catch your specific attack
    bad_keywords = [
        'select', 'union', 'insert', 'drop', 'script', 'alert', 
        'etc/passwd', 'bin/sh', 'admin', 'or', 'and', '1=1'
    ]
    keyword_hits = sum(1 for kw in bad_keywords if kw in url_decoded)

    return [length, special_chars, entropy, keyword_hits, ip_history_count]