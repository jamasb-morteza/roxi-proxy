"""Read-only, repeatable import of Throne groups and standalone profiles."""
import json
from pathlib import Path
import sqlite3
from uuid import uuid4
from profiles import import_profiles


def read_snapshot(path):
    with sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True, timeout=3) as db:
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        groups=[dict(r) for r in db.execute('SELECT g.id,g.name,g.front_proxy_id,g.landing_proxy_id FROM groups g LEFT JOIN groups_order o ON o.group_id=g.id ORDER BY o.display_order,g.id')]
        rows=db.execute('SELECT id,gid,name,outbound_json FROM profiles ORDER BY id LIMIT 251').fetchall()
        if len(rows)>250:
            raise ValueError('Import at most 250 Throne profiles at a time.')
        return groups,[dict(r) for r in rows]


def identity(engine,config):
    return engine,json.dumps(config,sort_keys=True)


def merge(state,path,groups,rows):
    target=state.setdefault('groups',{}).setdefault('profiles',{})
    profiles=state['profiles']
    sources=state.setdefault('throneImports',{}).setdefault(str(Path(path).resolve()),{})
    group_map=sources.setdefault('groups',{})
    profile_map=sources.setdefault('profiles',{})
    added=reused=skipped=0
    used=set()
    blocked={g['id'] for g in groups if g['front_proxy_id']>=0 or g['landing_proxy_id']>=0}
    for g in groups:
        source_id=str(g['id'])
        key=group_map.get(source_id)
        label=(g['name'] or 'Throne group').strip()[:60] or 'Throne group'
        if key not in target:
            # Do not silently commandeer unrelated local groups with the same name.
            base=label; n=2
            while label.casefold() in {v.casefold() for v in target.values()}:
                label=f'{base[:48]} (Throne {n})';n+=1
            key=uuid4().hex;group_map[source_id]=key
        else:
            label=target[key]
        target[key]=label
    for row in rows:
        try:
            if row['gid'] in blocked:
                raise ValueError('Chained group requires a chain-aware provider.')
            group=group_map[str(row['gid'])]
            entries=import_profiles(row['outbound_json'])
            if len(entries)!=1:
                raise ValueError('Expected one standalone outbound.')
            name,engine,config=entries[0]
            key=profile_map.get(str(row['id']))
            wanted=identity(engine,config)
            if key not in profiles or key in used or identity(profiles[key]['engine'],profiles[key]['config'])!=wanted:
                key=next((k for k,p in profiles.items() if k not in used and identity(p['engine'],p['config'])==wanted),None)
            if key is None:
                key=uuid4().hex
                profiles[key]={'name':str(row['name'] or name)[:100],'engine':engine,'config':config}
                added+=1
            else:
                reused+=1
            profiles[key]['group']=group
            profile_map[str(row['id'])]=key
            used.add(key)
        except (ValueError,TypeError,KeyError):
            skipped+=1
    return {'imported':added,'reused':reused,'skipped':skipped,'groups':len(groups),
            'message':f'Imported {len(groups)} Throne groups: {added} new, {reused} matched, {skipped} unsupported connections.'}
