"""Read-only audit helpers; lexical identity checks are not compilation or admission."""
import hashlib
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re

MAX_JSON=16*1024**2
MAX_RULE=1024**2
MAX_FILE=8*1024**2

def require(ok,message):
    if not ok:raise ValueError(message)

def bounded(path,limit=MAX_FILE):
    with Path(path).open('rb') as f:data=f.read(limit+1)
    require(len(data)<=limit,'Audit file exceeds budget: '+Path(path).name)
    return data

def read_json(path):
    def invalid(value):raise ValueError('Non-finite JSON constant: '+value)
    def unique(pairs):
        result={}
        for key,value in pairs:
            require(key not in result,'Duplicate JSON key: '+key);result[key]=value
        return result
    return json.loads(bounded(path,MAX_JSON),parse_constant=invalid,object_pairs_hook=unique)

def digest(path):return hashlib.sha256(bounded(path)).hexdigest()

def within(root,value):
    require(isinstance(value,str) and value and '\\' not in value,'Invalid evidence path')
    p=PurePosixPath(value)
    require(not p.is_absolute() and not PureWindowsPath(value).drive and '..' not in p.parts and p.as_posix()==value,'Unsafe evidence path')
    root=Path(root).resolve();f=root/Path(*p.parts)
    require(f.resolve().is_relative_to(root) and f.is_file(),'Missing or escaped evidence')
    for parent in (f,*f.parents):
        if parent==root:break
        require(not parent.is_symlink(),'Evidence symlink rejected')
    return f

def yara_declarations(data):
    """Return public detection IDs and private/global helper IDs, ignoring comments/literals."""
    require(len(data)<=MAX_RULE,'Rule source budget exceeded')
    text=data.decode('utf-8-sig');tokens=[];i=0;previous=None
    while i<len(text):
        c=text[i]
        if c.isspace():i+=1;continue
        if text.startswith('//',i):
            end=text.find('\n',i+2);i=len(text) if end<0 else end+1;continue
        if text.startswith('/*',i):
            end=text.find('*/',i+2);require(end>=0,'Unclosed YARA comment');i=end+2;continue
        if c=='"' or (c=='/' and previous in ('=','(',',','matches')):
            endchar=c;j=i+1;in_class=False
            while j<len(text):
                if text[j]=='\\':j+=2;continue
                if endchar=='/':
                    if text[j]=='[':in_class=True
                    elif text[j]==']':in_class=False
                if text[j]==endchar and not in_class:break
                j+=1
            require(j<len(text),'Unclosed YARA literal')
            previous='literal';i=j+1;continue
        if c.isalpha() or c=='_':
            j=i+1
            while j<len(text) and (text[j].isalnum() or text[j]=='_'):j+=1
            token=text[i:j];i=j
        else:token=c;i+=1
        tokens.append(token);previous=token
    depth=0;public=[];helpers=[]
    for k,token in enumerate(tokens):
        if token=='{':depth+=1
        elif token=='}':depth-=1
        elif token=='rule' and depth==0:
            require(k+1<len(tokens) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',tokens[k+1]),'Invalid YARA declaration')
            flags=[];j=k-1
            while j>=0 and tokens[j] in ('private','global'):flags.append(tokens[j]);j-=1
            (helpers if flags else public).append(tokens[k+1])
    require(depth==0,'Unbalanced YARA braces')
    require(len(public)==len(set(public)) and len(helpers)==len(set(helpers)) and not (set(public)&set(helpers)),'Duplicate source declarations')
    return public,helpers
