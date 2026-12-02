"""Opt-in process-local immutable compilation/parsing reuse, never a disk trust shortcut."""
from collections import OrderedDict
import os
from threading import RLock

LOCK=RLock()
YARA=OrderedDict()
SIGMA=OrderedDict()

def enabled():
    value=os.environ.get('AEGISAV_RULE_CACHE','0')
    if value not in ('0','1'):raise ValueError('AEGISAV_RULE_CACHE must be 0 or 1')
    return value=='1'

def get(cache,key):
    with LOCK:
        value=cache.get(key)
        if value is not None:cache.move_to_end(key)
        return value

def put(cache,key,value):
    with LOCK:
        cache[key]=value;cache.move_to_end(key)
        while len(cache)>4:cache.popitem(last=False)

def clear():
    with LOCK:YARA.clear();SIGMA.clear()
