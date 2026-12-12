import json
import unittest
from throne_import import merge

class ThroneImportTests(unittest.TestCase):
    def test_group_import_repeat_and_preserve(self):
        c={'type':'socks','server':'127.0.0.1','server_port':1080}
        key='a'*32
        state={'profiles':{key:{'name':'Original','engine':'sing-box','config':c}},'apps':{'app':{'profile':key}}}
        groups=[{'id':1,'name':'One','front_proxy_id':-1,'landing_proxy_id':-1},{'id':2,'name':'Two','front_proxy_id':-1,'landing_proxy_id':-1}]
        rows=[{'id':9,'gid':1,'name':'Original','outbound_json':json.dumps(c)},{'id':10,'gid':2,'name':'New','outbound_json':json.dumps(dict(c,server_port=1081))}]
        first=merge(state,'/tmp/test-throne.db',groups,rows)
        self.assertEqual((first['imported'],first['reused'],first['skipped']),(1,1,0))
        second=merge(state,'/tmp/test-throne.db',groups,rows)
        self.assertEqual((second['imported'],second['reused']),(0,2))
        self.assertEqual(state['apps']['app']['profile'],key)
        self.assertEqual(len(state['groups']['profiles']),2)
        self.assertEqual(len(state['profiles']),2)

    def test_chained_connections_not_imported(self):
        state = {"profiles": {}}
        groups = [{"id": 1, "name": "Chain", "front_proxy_id": 2, "landing_proxy_id": -1}]
        rows = [{"id": 1, "gid": 1, "name": "Chain", "outbound_json": json.dumps({"type":"socks","server":"127.0.0.1","server_port":1080})}]
        result = merge(state, "/tmp/test-throne.db", groups, rows)
        self.assertEqual(result["skipped"], 1)
        self.assertFalse(state["profiles"])
