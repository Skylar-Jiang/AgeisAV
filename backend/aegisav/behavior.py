"""Bounded offline Sysmon evidence. Log text is data, never executable input."""
from collections import Counter
from .course_profiles import sigma_dirs, sigma_profile
from datetime import datetime, timezone
import fnmatch
from functools import lru_cache
import hashlib
import json
import ntpath
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import copy
from . import rule_cache

MAX_BYTES = 4*1024**2
MAX_EVENTS = 1000
RULE_ROOT = Path(__file__).resolve().parents[2]/'rules/sigma'
RULE_EVENTS = {'process_creation': 1, 'network_connection': 3, 'driver_load': 6, 'image_load': 7,
               'create_remote_thread': 8, 'process_access': 10, 'file_event': 11, 'registry_set': 13,
               'pipe_created': 17, 'dns_query': 22, 'process_tampering': 25}

def event_for_rule(rule):
    source = rule.get('logsource', {})
    if not isinstance(source,dict):
        return None
    if source.get('product') != 'windows' or source.get('service', 'sysmon') != 'sysmon' or set(source) - {'product','category','service'}:
        return None
    category=source.get('category')
    return RULE_EVENTS.get(category) if isinstance(category,str) else None

KINDS = {1:'process_create', 3:'network', 5:'process_end', 6:'driver_load', 7:'image_load', 8:'remote_thread', 9:'raw_access_read',
         10:'process_access', 11:'file', 12:'registry', 13:'registry', 14:'registry', 17:'pipe', 18:'pipe_connected',
         22:'dns', 23:'file', 24:'clipboard_change', 25:'process_tampering', 26:'file', 255:'sensor_error'}
REQUIRED = {1:['ProcessGuid','ProcessId','Image','CommandLine'], 3:['ProcessGuid','ProcessId','DestinationIp'],
            5:['ProcessGuid','ProcessId'], 7:['ProcessGuid','Image','ImageLoaded','Hashes'], 11:['ProcessGuid','TargetFilename'],
            12:['ProcessGuid','TargetObject'], 13:['ProcessGuid','TargetObject'],
            14:['ProcessGuid','TargetObject'], 22:['ProcessGuid','QueryName'],
            23:['ProcessGuid','TargetFilename'], 26:['ProcessGuid','TargetFilename'],
            6:['ImageLoaded'], 8:['SourceProcessGuid','SourceImage','TargetImage'],
            10:['SourceProcessGuid','SourceImage','TargetImage','GrantedAccess'],
            24:['ProcessGuid','ProcessId','Image','Session'],
            9:['ProcessGuid','Image','Device'], 18:['ProcessGuid','Image','PipeName'],
            17:['ProcessGuid','Image','PipeName'], 25:['ProcessGuid','Image','Type']}
SIGMA_EVENT_IDS = {category: (identity,) for category, identity in RULE_EVENTS.items()}


def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace('Z','+00:00'))
        return parsed.astimezone(timezone.utc).isoformat(timespec='microseconds') if parsed.tzinfo else None
    except ValueError:
        return None


def load_rules(root=RULE_ROOT, rule_profile="public"):
    rules = [r for directory in (root, *sigma_dirs(root, rule_profile)) for r in _load_directory(directory)]
    ids = [r["id"] for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate Sigma rule ID")
    return rules

def _load_directory(root):
    import yaml
    try:
        manifest = json.loads((root/'manifest.json').read_bytes())
        assets=[]
        for row in manifest['rules']:
            path = root/row['file']
            if path.parent != root or path.suffix != '.yml':
                raise ValueError('Invalid asset path')
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != row['sha256']:
                raise ValueError('Rule asset integrity failed')
            assets.append((row,data))
        use_cache=rule_cache.enabled()
        key=(str(root.resolve()),hashlib.sha256(json.dumps(manifest,sort_keys=True).encode()).hexdigest())
        cached=rule_cache.get(rule_cache.SIGMA,key) if use_cache else None
        if cached is not None:return copy.deepcopy(cached)
        rules = []
        for row,data in assets:
            rule = yaml.safe_load(data)
            rule.update(source=row['source'], asset_version=manifest['version'],
                        asset_sha256=row['sha256'], license=row.get('license', manifest['license']),
                        origin=row.get('origin', 'upstream' if root.name=='sigma' else 'course'),
                        rule_origin=root.name if root.name!='sigma' else 'public', rule_kind=row.get('kind','project_behavior' if row.get('origin')=='project' else 'upstream_behavior'),
                        validation=row.get('validation', 'not_validated_on_course_samples'))
            rules.append(rule)
        if not rules:
            raise ValueError('Rule assets empty')
        if use_cache:rule_cache.put(rule_cache.SIGMA,key,copy.deepcopy(rules))
        return rules
    except (OSError, KeyError, ValueError, yaml.YAMLError) as error:
        raise ValueError('Sigma assets unavailable or invalid') from error


def combine(values, mode):
    # Three-valued logic: absent telemetry cannot prove a selector false.
    if mode == 'all':
        return False if False in values else None if None in values else True
    return True if True in values else None if None in values else False


@lru_cache(maxsize=512)
def pattern(value):
    # Only Sigma string wildcards. No user-supplied regex is evaluated.
    out = ''
    i = 0
    while i < len(value):
        char = value[i]
        if char == '\\' and i+1 < len(value) and value[i+1] in '*?\\':
            i += 1
            out += re.escape(value[i])
        else:
            out += '.*' if char == '*' else '.' if char == '?' else re.escape(char)
        i += 1
    return out


# Only the reviewed, bounded course expression is supported; arbitrary regex remains rejected.
COURSE_TASKKILL_PATTERN = '(?i)\\s/f\\s+(?:.*\\s)?/im\\s+"?(?:explorer|taskmgr|regedit|notepad|chrome|firefox|msedge)\\.exe(?:"|\\s|$)|\\s/im\\s+"?(?:explorer|taskmgr|regedit|notepad|chrome|firefox|msedge)\\.exe"?\\s+(?:.*\\s)?/f(?:\\s|$)'

def selector(node, fields):
    if isinstance(node, list) and node:
        return combine([selector(row, fields) for row in node], 'any')
    if not isinstance(node, dict) or not node:
        raise ValueError('Only nonempty field maps or lists of maps are supported')
    answers = []
    for key, raw in node.items():
        field, *mods = key.split('|')
        if field == 'Hashes' and mods == ['re'] and isinstance(raw,str):
            # Admit only the fixed SHA256 token grammar, not arbitrary regex.
            prefix=r'(?i)(?:^|[,;])\s*SHA256='
            suffix=r'(?=$|[,;])'
            if raw.startswith(prefix) and raw.endswith(suffix):
                digest=raw[len(prefix):-len(suffix)]
                if re.fullmatch(r'[A-Fa-f0-9]{64}',digest):
                    actual=fields.get(field)
                    tokens={t.strip().casefold() for t in re.split('[,;]',actual)} if actual is not None else set()
                    answers.append(None if actual is None else ('sha256='+digest.casefold()) in tokens)
                    continue
        if field == 'CommandLine' and mods == ['re'] and raw == COURSE_TASKKILL_PATTERN:
            answers.append(None if field not in fields else bool(re.search(COURSE_TASKKILL_PATTERN, fields[field])))
            continue
        if any(m not in ('contains','startswith','endswith','all') for m in mods) or len(set(mods)) != len(mods):
            raise ValueError('Unsupported Sigma modifier')
        operators = [m for m in mods if m != 'all']
        if len(operators) > 1:
            raise ValueError('Unsupported modifier chain')
        values = raw if isinstance(raw, list) else [raw]
        if not values or any(not isinstance(v, str) or len(v)>4096 for v in values):
            raise ValueError('Only bounded string values supported')
        expressions = [pattern(v.casefold()) for v in values]
        if field not in fields:
            answers.append(None)
            continue
        actual = fields[field].casefold()
        op = operators[0] if operators else 'exact'
        matches = [bool(re.fullmatch(('.*' if op in ('contains','endswith') else '')+p+
                                    ('.*' if op in ('contains','startswith') else ''), actual, re.DOTALL)) for p in expressions]
        answers.append(combine(matches,'all' if 'all' in mods else 'any'))
    return combine(answers, 'all')


def condition(expression, selections):
    if not isinstance(expression, str) or len(expression)>1024:
        raise ValueError('Unsupported Sigma condition')
    tokens = re.findall(r'[A-Za-z0-9_*]+|[()]', expression)
    if ''.join(tokens) != re.sub(r'\s+', '', expression):
        raise ValueError('Unsupported Sigma condition')
    position = 0
    def atom():
        nonlocal position
        if position >= len(tokens):
            raise ValueError('Incomplete condition')
        token = tokens[position]; position += 1
        if token == 'not':
            value = atom()
            return None if value is None else not value
        if token == '(':
            value = chain('or')
            if position >= len(tokens) or tokens[position] != ')':
                raise ValueError('Unclosed condition')
            position += 1
            return value
        if token in ('all','1'):
            if position+1 >= len(tokens) or tokens[position] != 'of':
                raise ValueError('Unsupported quantifier')
            names = tokens[position+1]; position += 2
            keys = list(selections) if names=='them' else [k for k in selections if fnmatch.fnmatchcase(k,names)]
            if not keys:
                raise ValueError('No matching selectors')
            return combine([selections[k] for k in keys], 'all' if token=='all' else 'any')
        if token not in selections:
            raise ValueError('Unknown selector')
        return selections[token]
    def chain(operator):
        nonlocal position
        values = [chain('and') if operator=='or' else atom()]
        while position < len(tokens) and tokens[position] == operator:
            position += 1
            values.append(chain('and') if operator=='or' else atom())
        return combine(values,'any' if operator=='or' else 'all')
    result = chain('or')
    if position != len(tokens):
        raise ValueError('Unsupported condition tail')
    return result


def rule_event_ids(rule):
    identity=event_for_rule(rule)
    if identity is None:
        raise ValueError('Unsupported logsource')
    return (identity,)


def evaluate_rule(rule, event):
    try:
        applicable = rule_event_ids(rule)
        detection = rule['detection']
        selections = {name:selector(value, event.get('fields',{})) for name,value in detection.items() if name!='condition'}
        value = condition(detection['condition'], selections)
    except (KeyError, TypeError, ValueError) as error:
        return dict(status='unsupported', reason=str(error))
    if ('event_id' in event and event['event_id'] not in applicable or
            'provider' in event and event['provider'] != 'Microsoft-Windows-Sysmon'):
        return dict(status='not_observed')
    return dict(status='field_incompatible' if value is None else 'matched' if value else 'no_match')


def winlog_event(row):
    if not isinstance(row,dict) or not isinstance(row.get('winlog'),dict) or 'events' in row:
        raise ValueError('Expected a Winlogbeat object per line')
    log=row['winlog']
    fields=log.get('event_data',{})
    if not isinstance(fields,dict) or len(fields)>64:
        raise ValueError('Invalid winlog.event_data')
    record=log.get('record_id')
    return dict(event_id=log.get('event_id'), computer=log.get('computer_name'),
                provider=log.get('provider_name'), timestamp=row.get('@timestamp'),
                record_id=str(record) if type(record) is int else record,
                fields={k:str(v) if type(v) is int else v for k,v in fields.items()})


def parse(data):
    if len(data)>MAX_BYTES:
        raise ValueError('Behavior log exceeds 4 MiB')
    try:
        text = data.decode('utf-8-sig')
        if '\x00' in text or '<!DOCTYPE' in text.upper() or '<!ENTITY' in text.upper():
            raise ValueError('UTF-8 only; XML DTD/entities and EVTX are not supported')
        if text.lstrip().startswith('<'):
            root = ET.fromstring(text)
            def local(tag): return tag.rsplit('}',1)[-1]
            if local(root.tag) not in ('Events','Event'):
                raise ValueError('Expected Sysmon Event or Events XML')
            rows = []
            for node in ([root] if local(root.tag)=='Event' else list(root)):
                if local(node.tag) != 'Event':
                    raise ValueError('Unexpected XML element')
                system = next((x for x in node if local(x.tag)=='System'), None)
                values = {local(x.tag):x for x in system} if system is not None else {}
                def val(name): return values[name].text if name in values else None
                fields = {}
                for container in node:
                    if local(container.tag)=='EventData':
                        for x in container:
                            name = x.attrib.get('Name')
                            if name in fields:
                                raise ValueError('Duplicate XML event field')
                            fields[name] = x.text or ''
                rows.append(dict(event_id=val('EventID'), record_id=val('EventRecordID'),
                    computer=val('Computer'), timestamp=values.get('TimeCreated',ET.Element('x')).get('SystemTime'),
                    provider=values.get('Provider',ET.Element('x')).get('Name'), fields=fields))
                if len(rows)>MAX_EVENTS:
                    raise ValueError('Behavior event limit 1000 exceeded')
            return rows, 'sysmon_xml'
        def unique(pairs):
            result = {}
            for key,value in pairs:
                if key in result:
                    raise ValueError('Duplicate JSON field')
                result[key]=value
            return result
        try:
            body = json.loads(text, object_pairs_hook=unique)
        except json.JSONDecodeError:
            rows = []
            for line in text.split('\n'):
                if line.strip():
                    if len(rows)>=MAX_EVENTS:
                        raise ValueError('Behavior event limit 1000 exceeded')
                    rows.append(winlog_event(json.loads(line, object_pairs_hook=unique)))
            if not rows:
                raise ValueError('Empty behavior log')
            return rows, 'winlogbeat_jsonl'
        if isinstance(body,dict) and 'winlog' in body:
            return [winlog_event(body)], 'winlogbeat_json'
        if not isinstance(body,dict) or set(body)!={'events'} or not isinstance(body['events'],list):
            raise ValueError('Expected normalized JSON object with events array')
        if len(body['events'])>MAX_EVENTS:
            raise ValueError('Behavior event limit 1000 exceeded')
        return body['events'], 'sysmon_json_v1'
    except (UnicodeError, ET.ParseError, RecursionError, json.JSONDecodeError) as error:
        raise ValueError('Invalid UTF-8 Sysmon XML / normalized JSON / Winlogbeat JSONL; EVTX must be exported first') from error


def correlate(events):
    nodes = []
    for e in events:
        if e['event_id']==1 and e['computer'] and e['timestamp']:
            f = e['fields']
            nodes.append(dict(id='p'+str(len(nodes)), computer=e['computer'], guid=f.get('ProcessGuid'),
                pid=f.get('ProcessId'), image=f.get('Image'), start=e['timestamp'], end=None,
                parent_id=None, event_ids=[e['id']], creation_event=e['id'], hashes=f.get('Hashes','')))
    by_guid, by_pid = {}, {}
    for node in nodes:
        host=node['computer'].casefold()
        if node['guid']:
            by_guid.setdefault((host,node['guid'].casefold()),[]).append(node)
        if node['pid']:
            by_pid.setdefault((host,node['pid']),[]).append(node)

    def candidates(e, guid, pid):
        if not e['computer'] or not e['timestamp']:
            return []
        host=e['computer'].casefold()
        pool=by_guid.get((host,guid.casefold()),()) if guid else by_pid.get((host,pid),())
        return [n for n in pool if n['start']<=e['timestamp'] and
                (not pid or not n['pid'] or pid==n['pid'])]
    def image_conflict(node, image, guid):
        # Reject contradictory evidence only after resolving a unique lifetime.
        if not image or not node['image']:
            return False
        actual, expected = image.casefold(), node['image'].casefold()
        # Some GUID-bound Sysmon records contain only the basename or a placeholder.
        if guid and (actual=='<unknown process>' or actual==ntpath.basename(expected)):
            return False
        return actual!=expected

    for e in sorted(events,key=lambda row:row['timestamp'] or ''):
        if e['event_id']==5:
            found = candidates(e,e['fields'].get('ProcessGuid'),e['fields'].get('ProcessId'))
            found = [n for n in found if n['end'] is None]
            if len(found)==1 and not image_conflict(found[0],e['fields'].get('Image'),e['fields'].get('ProcessGuid')):
                found[0]['end']=e['timestamp']
    for e in events:
        f=e['fields']
        prefix='SourceProcess' if e['event_id'] in (8,10) else 'Process'
        guid=f.get(prefix+'Guid')
        found=candidates(e,guid,f.get(prefix+'Id'))
        found=[n for n in found if not n['end'] or e['timestamp']<=n['end']]
        if len(found)==1 and image_conflict(found[0],f.get('SourceImage' if prefix=='SourceProcess' else 'Image'),guid):
            found=[]
        if not guid and len(found)==1 and not found[0]['end']:
            found=[]
        e['process_id']=found[0]['id'] if len(found)==1 else None
        if len(found)==1:
            n=found[0]
            if e['id'] != n['creation_event']:
                n['event_ids'].append(e['id'])
            if e['event_id']==1 and f.get('ParentProcessGuid'):
                parents=candidates(e,f['ParentProcessGuid'],None)
                parents=[p for p in parents if p is not n and p['start']<n['start'] and
                         (not p['end'] or n['start']<=p['end'])]
                parent_pid=f.get('ParentProcessId')
                if (len(parents)==1 and not image_conflict(parents[0],f.get('ParentImage'),False)
                        and (not parent_pid or not parents[0]['pid'] or parent_pid==parents[0]['pid'])):
                    n['parent_id']=parents[0]['id']
    return nodes


def dropped_script_chains(events, nodes):
    """Correlate a temporary script launch with a sibling EXE and batch drop."""
    scripts, drops, chains = {}, {}, {}
    for e in events:
        f, pid = e['fields'], e['process_id']
        if not pid or e['missing_fields'] or not f.get('ProcessGuid'):
            continue
        if e['event_id']==11:
            if not f.get('Image') or f['Image'].casefold()!=(nodes[pid]['image'] or '').casefold():
                continue
            path=f['TargetFilename'].casefold()
            folder, _, filename=path.rpartition('\\')
            if not folder:
                continue
            if path.endswith(('.vbs','.js','.jse','.vbe')) and '\\temp\\' in path:
                scripts[pid,path]=e
            elif filename.endswith(('.exe','.bat','.cmd')):
                kind='exe' if filename.endswith('.exe') else 'batch'
                drops.setdefault(pid,{}).setdefault(folder,{})[kind]=e
        elif e['event_id']==1 and f['Image'].casefold().endswith(('\\wscript.exe','\\cscript.exe')):
            parent=nodes[pid]['parent_id']
            if parent not in drops or parent in chains:
                continue
            # Only the first argument after recognized host switches can be the script.
            match=re.match(r'^\s*(?:"[^"]+"|\S+)\s+(?://(?:b|nologo|i|u)\s+){0,4}(?:"([^"]+)"|([^\s"]+))(?=\s|$)',
                           f['CommandLine'].casefold())
            script=scripts.get((parent,match[1] or match[2])) if match else None
            if not script:
                continue
            for pair in drops[parent].values():
                if len(pair)!=2:
                    continue
                evidence=sorted([script,*pair.values()],key=lambda row:row['timestamp'])
                elapsed=datetime.fromisoformat(e['timestamp'])-datetime.fromisoformat(evidence[0]['timestamp'])
                if elapsed.total_seconds() <= 60:
                    chains[parent]=dict(kind='temporary_script_drop',process_id=parent,
                        event_ids=[nodes[parent]['creation_event'],*[row['id'] for row in evidence],e['id']])
                    break
    return list(chains.values())


def behavior_chains(events, processes):
    """One example per process and signal. Equal timestamps imply no ordering."""
    nodes = {n['id']: n for n in processes}
    starts = {e['id']: e for e in events if e['event_id']==1}
    recent, signals = {}, {}
    ordered=sorted(events, key=lambda row: row['timestamp'] or '')
    for e in ordered:
        pid, kind, fields = e['process_id'], e['event_id'], e['fields']
        if not pid or e['missing_fields'] or kind not in (8, 10, 11, 13):
            continue
        node = nodes[pid]
        source = fields.get('Image' if kind in (11,13) else 'SourceImage', '').casefold()
        if not source or source != (node['image'] or '').casefold() or not node['guid']:
            continue
        target = fields.get('TargetProcessGuid', '').casefold()
        image = fields.get('TargetImage', '').casefold()
        now = datetime.fromisoformat(e['timestamp'])

        if kind == 13:
            creation=starts[node['creation_event']]
            command=creation['fields'].get('CommandLine','').casefold()
            script=fields.get('Details','').strip().strip('"').casefold()
            if (source.endswith('\\reg.exe') and ' add ' in command and 'userinitmprlogonscript' in command
                    and fields['TargetObject'].casefold().endswith('\\environment\\userinitmprlogonscript')
                    and script.endswith(('.bat','.cmd','.vbs','.ps1','.js')) and (' '+script+' ' in command+' ' or '"'+script+'"' in command)
                    and (now-datetime.fromisoformat(node['start'])).total_seconds() <= 60):
                signals.setdefault((pid,'logon_script'),dict(kind='logon_script',process_id=pid,
                    event_ids=[creation['id'],e['id']]))
            continue

        def pair(name, side, key):
            previous = recent.get((pid, name, key, not side))
            recent[pid, name, key, side] = (now, e['id'])
            if previous and (now-previous[0]).total_seconds() <= 60:
                signals.setdefault((pid,name), dict(kind=name, process_id=pid,
                    event_ids=[node['creation_event'], previous[1], e['id']]))

        if kind == 11:
            if fields.get('ProcessGuid') and fields['TargetFilename'].casefold().endswith('.dmp'):
                pair('sensitive_read_dump', False, None)
        elif target and target != node['guid'].casefold():
            if kind == 8:
                pair('memory_write_thread', False, (target, image))
                if source.endswith('\\mavinject.exe'):
                    command = starts[node['creation_event']]['fields'].get('CommandLine', '').casefold()
                    match = re.search(r'\s([1-9]\d{0,9})\s+/injectrunning\s+.+\.dll(?:"|\s|$)', command)
                    if (match and match[1] == fields.get('TargetProcessId')
                            and 0 <= (now - datetime.fromisoformat(node['start'])).total_seconds() <= 60):
                        signals.setdefault((pid, 'mavinject_remote_thread'), dict(
                            kind='mavinject_remote_thread', process_id=pid,
                            event_ids=[node['creation_event'], e['id']]))
            elif re.fullmatch(r'0[xX][0-9a-fA-F]{1,8}', fields['GrantedAccess']):
                mask = int(fields['GrantedAccess'], 16)
                if mask & 0x20:
                    pair('memory_write_thread', True, (target, image))
                if mask & 0x10 and image.endswith('\\lsass.exe'):
                    pair('sensitive_read_dump', True, None)
    return list(signals.values()) + dropped_script_chains(ordered, nodes)


def analyze(data, rules=None, rule_profile="public"):
    selected_profile = sigma_profile(rule_profile)
    rows, source_format = parse(data)
    events=[]; errors=[]; normalized_bytes=0
    for index,row in enumerate(rows):
        try:
            if not isinstance(row,dict) or isinstance(row.get('event_id'),bool):
                raise ValueError('Invalid event object')
            raw_id=row['event_id']
            if not isinstance(raw_id,(str,int)) or not str(raw_id).isdigit():
                raise ValueError('Event ID must be an integer')
            identity=int(raw_id)
            fields=row.get('fields',{})
            if not isinstance(fields,dict) or len(fields)>64 or any(not isinstance(k,str) or len(k)>128 or
                not isinstance(v,str) or len(v)>4096 for k,v in fields.items()):
                raise ValueError('Invalid or oversized event fields')
            for key in ('computer','provider','record_id','timestamp'):
                if row.get(key) is not None and (not isinstance(row[key],str) or len(row[key])>256):
                    raise ValueError('Invalid event metadata')
            if identity in (8,10):
                for name in ('SourceProcess','TargetProcess'):
                    if name+'GUID' in fields:
                        if name+'Guid' in fields:
                            raise ValueError('Duplicate process GUID field')
                        fields[name+'Guid']=fields.pop(name+'GUID')
            time=timestamp(row.get('timestamp'))
            missing=[key for key in REQUIRED.get(identity,[]) if not fields.get(key)]
            missing += [key for key in ('computer','provider') if not row.get(key)]
            if not time: missing.append('timestamp_with_timezone')
            e=dict(id='e'+str(index), input_index=index, event_id=identity, record_id=row.get('record_id'),
                provider=row.get('provider'), computer=row.get('computer'), timestamp=time,
                timestamp_raw=row.get('timestamp'), fields=fields, kind=KINDS.get(identity,'unsupported'),
                missing_fields=missing, process_id=None)
            normalized_bytes+=len(json.dumps(e,ensure_ascii=False).encode())
            if normalized_bytes>768*1024:
                raise OverflowError('Normalized evidence exceeds 768 KiB; split the log')
            events.append(e)
        except (KeyError, TypeError, ValueError) as error:
            errors.append(dict(index=index, reason=str(error)[:160]))
    sysmon=[e for e in events if e['provider']=='Microsoft-Windows-Sysmon']
    processes=correlate(sysmon)
    chains=behavior_chains(sysmon, processes)
    matches=[]; results=[]
    try:
        rules=load_rules(rule_profile=selected_profile) if rules is None else rules
        rules_error=None
    except ValueError as error:
        rules=[]; rules_error=str(error)
    for rule in rules:
        try:
            applicable = rule_event_ids(rule)
        except ValueError:
            applicable = ()
        compatible=[e for e in sysmon if e['event_id'] in applicable]
        statuses=Counter(); ids=[]
        # Validate even when there are no compatible events.
        validation=evaluate_rule(rule,{'fields':{}})
        if validation['status']=='unsupported':
            statuses['unsupported']=1
        else:
            for e in compatible:
                state=evaluate_rule(rule,e)['status']; statuses[state]+=1
                if state=='matched': ids.append(e['id'])
        state=('unsupported' if statuses['unsupported'] else 'matched' if ids else
               'field_incompatible' if statuses['field_incompatible'] else 'no_match' if compatible else 'not_observed')
        result=dict(rule_id=rule['id'], title=rule['title'], level=rule.get('level'), author=rule.get('author'),
            source=rule.get('source'), license=rule.get('license'), asset_version=rule.get('asset_version'),
            asset_sha256=rule.get('asset_sha256'), rule_origin=rule.get('rule_origin','public'), rule_kind=rule.get('rule_kind'), status=state, event_statuses=dict(statuses),
            reason=validation.get('reason'), event_ids=ids,
            origin=rule.get('origin'), rule_status=rule.get('status'), validation=rule.get('validation'),
            description=rule.get('description'), tags=rule.get('tags', []),
            falsepositives=rule.get('falsepositives', []), logsource=rule.get('logsource'),
            applicable_event_ids=list(applicable), evaluated_events=len(compatible))
        results.append(result)
        if ids: matches.append(result)
    observed=sorted({e['event_id'] for e in sysmon})
    incomplete=bool(errors or len(sysmon)!=len(events) or any(e['missing_fields'] or e['kind'] in ('unsupported','sensor_error') for e in events) or
                    any(r['status'] in ('unsupported','field_incompatible') for r in results))
    evaluated_ids=sorted({identity for r in results if r['status'] != 'unsupported' for identity in r['applicable_event_ids']})
    status='unavailable' if rules_error else 'incomplete' if incomplete else 'matched' if matches or chains else 'no_match' if set(observed)&set(evaluated_ids) else 'not_observed'
    return dict(schema=1, parser_version='sysmon-offline-v4', status=status, rule_profile=selected_profile,
        source=dict(sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data), format=source_format),
        static_policy_modified=False, events=events, processes=processes, chains=chains, matches=matches, rules=results,
        rules_error=rules_error, parse_errors=errors,
        coverage=dict(input_events=len(rows), parsed_events=len(events), sysmon_events=len(sysmon),
            observed_event_ids=observed, unsupported_event_ids=sorted(set(observed)-set(KINDS)),
            unobserved_event_ids=sorted(set(KINDS)-set(observed)),
            missing_field_events=sum(bool(e['missing_fields']) for e in events),
            rule_count=len(results), project_rule_count=sum(r['origin']=='project' for r in results),
            rule_event_ids=evaluated_ids, unobserved_rule_event_ids=sorted(set(evaluated_ids)-set(observed)),
            sensor_configuration_known=False, completeness_proven=False),
        limits=dict(max_bytes=MAX_BYTES,max_events=MAX_EVENTS,normalized_evidence_bytes=768*1024),
        correlation_policy='host-guid-time-v3; reject conflicting images and parent PID; chains use GUID and 60s co-occurrence; pid fallback only inside unique explicit closed lifetime',
        interpretation='Rule matches are reviewable behavior signals, not proof of malware; missing events do not prove safety')
