#!/usr/bin/env python3
"""Journal quarantine ingress so uploads participate in durability accounting.

The filesystem import is atomic but cannot share a transaction with SQLite.
Reconciliation records imports interrupted between rename and event commit.
No payload bytes, names or paths are emitted to global journal events.
"""
from quarantine import opaque

INVENTORY_SESSION='00000000-0000-4000-8000-000000000000'

class Inventory:
    def __init__(self,evidence,samples):
        self.evidence,self.samples=evidence,samples
        with evidence.lock,evidence.db:
            evidence.db.execute('''CREATE TABLE IF NOT EXISTS sample_inventory(
 sample TEXT PRIMARY KEY,sha256 TEXT NOT NULL,length INTEGER NOT NULL,recorded INTEGER NOT NULL)''')
        self.after=''

    def record(self,metadata):
        import time
        sid=opaque(metadata['sample_id']);store=self.evidence
        with store.lock,store.db:
            previous=store.db.execute('SELECT sha256,length FROM sample_inventory WHERE sample=?',(sid,)).fetchone()
            expected=(metadata['sha256'],metadata['length'])
            if previous:
                if previous!=expected:raise ValueError('quarantine inventory identity changed')
                return False
            store._capacity(8192)
            store.db.execute('INSERT INTO sample_inventory VALUES (?,?,?,?)',(sid,*expected,int(time.time())))
            store._event(INVENTORY_SESSION,'sample.imported',{'sample_id':sid,'sha256':metadata['sha256'],'length':metadata['length']})
            return True

    def reconcile(self,limit=100):
        if type(limit) is not int or not 1<=limit<=1000:raise ValueError('inventory page capacity')
        names=sorted(p.name for p in self.samples.root.iterdir() if not p.name.startswith('.') and p.name>self.after)
        count=0
        for name in names[:limit]:
            metadata,_=self.samples.item(name);self.record(metadata);self.after=name;count+=1
        if len(names)<=limit:self.after=''
        return count

    def catalog(self,after=''):
        if after:opaque(after)
        with self.evidence.lock:
            rows=self.evidence.db.execute('SELECT sample,sha256,length,recorded FROM sample_inventory WHERE sample>? ORDER BY sample LIMIT 101',(after,)).fetchall()
        selected=rows[:100]
        return {'samples':[{'sample_id':row[0],'sha256':row[1],'length':row[2],'recorded_at':row[3]} for row in selected],
                'has_more':len(rows)>100,'next_after':selected[-1][0] if selected else after}
