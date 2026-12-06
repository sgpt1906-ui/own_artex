import copy
import unittest
from analysis_mcp import TOOLS
from install_analysis_agent import install, KEY, DESCRIPTION, LEGACY_DESCRIPTION, PROMPT
from register_analysis import register, SPEC, NAME

class FakeAPI:
    def __init__(self):
        self.servers=[]; self.agents={}; self.visibility={}; self.config={}; self.prompt={}; self.bad_discovery=False
    def __call__(self,method,path,body=None,**kwargs):
        if path=='/api/agents' and method=='GET': result={'agents':list(self.agents.values())}
        elif path=='/api/agents' and method=='POST':
            self.agents[body['key']]=copy.deepcopy(body); result=body
        elif path=='/api/mcp' and method=='GET': result={'servers':self.servers}
        elif path=='/api/mcp' and method=='POST':
            row={**body,'id':body.get('id',max([item['id'] for item in self.servers],default=0)+10)}
            self.servers=[item for item in self.servers if item['id']!=row['id']]+[row]; result={'id':row['id']}
        elif path.startswith('/api/mcp/') and path.endswith('/refresh'):
            name=next(item['name'] for item in self.servers if item['id']==int(path.split('/')[3]))
            result={'tools':[] if self.bad_discovery else [{'name':'mcp__'+name+'__'+tool['name']} for tool in TOOLS]}
        elif path.startswith('/api/agents/'):
            parts=path.split('/'); key=parts[3]
            if len(parts)==4 and method=='PATCH': self.agents[key].update(body); result={}
            elif len(parts)==4 and method=='GET': result={'agent':self.agents[key],'prompt':self.prompt.get(key,{}).get('template','')}
            elif parts[4]=='visibility':
                if method=='PUT': self.visibility[key]=copy.deepcopy(body)
                result=self.visibility.get(key,{'mcp':[],'skill':[]})
            elif parts[4]=='config': self.config[key]=copy.deepcopy(body); result={}
            elif parts[4]=='prompt':
                if method=='PUT':self.prompt[key]=copy.deepcopy(body);result={}
                else:raise AssertionError('Prompt is read through GET /api/agents/{key}, not GET /prompt')
            else: raise AssertionError('unexpected agent route')
        else: raise AssertionError('unexpected API call')
        return 200,copy.deepcopy(result)

class AnalysisRegistrationTests(unittest.TestCase):
    def test_dedicated_agent_installs_narrow_mcp_and_no_shell(self):
        api=FakeAPI(); result=install(api,'private-token')
        self.assertTrue(result['created'])
        self.assertFalse(api.config[KEY]['interactive_shell'])
        self.assertFalse(api.config[KEY]['web_search'])
        self.assertEqual(api.visibility[KEY],{'mcp':[10],'skill':['binary-mobile-analysis']})
        self.assertEqual(api.agents[KEY]['description'],DESCRIPTION)
        self.assertEqual(api.config[KEY]['max_turns'],0)
    def test_reinstall_preserves_owner_edits(self):
        api=FakeAPI(); install(api,'private-token')
        api.prompt[KEY]={'template':'owner-edited'}
        api.visibility[KEY]={'mcp':[],'skill':[]}
        result=install(api,'private-token')
        self.assertFalse(result['created']); self.assertEqual(api.prompt[KEY]['template'],'owner-edited')
        self.assertEqual(api.visibility[KEY]['mcp'],[])
    def test_legacy_managed_agent_requires_prompt_review_without_overwriting(self):
        api=FakeAPI();api.agents[KEY]={'key':KEY,'description':LEGACY_DESCRIPTION}
        api.prompt[KEY]={'template':'owner-edited old agent'}
        result=install(api,'private-token')
        self.assertTrue(result['managed_prompt_review_required'])
        self.assertEqual(api.prompt[KEY]['template'],'owner-edited old agent')
    def test_current_prompt_uses_actual_admission_without_claiming_containment(self):
        self.assertIn('submitted_profile_contracts',PROMPT)
        self.assertIn('windows-host',PROMPT);self.assertIn('explicitly unisolated',PROMPT)
        self.assertNotIn('Unknown-file dynamic execution and the isolated Windows analysis profile are not enabled',PROMPT)

    def test_conflict_is_not_overwritten(self):
        api=FakeAPI(); api.agents[KEY]={'key':KEY,'description':'owner-created'}
        with self.assertRaises(ValueError): install(api,'private-token')
    def test_failed_discovery_leaves_pending_marker_and_no_bindings(self):
        api=FakeAPI(); api.bad_discovery=True
        with self.assertRaises(ValueError): install(api,'private-token')
        self.assertEqual(api.visibility[KEY],{'mcp':[],'skill':[]})
        self.assertFalse(api.servers[0]['enabled'])
        with self.assertRaises(ValueError): install(api,'private-token')
    def test_exact_incomplete_performance_agent_recovers_without_touching_owner_namespace(self):
        from install_analysis_agent import NAME as AGENT_NAME
        key='binary_mobile_performance';api=FakeAPI()
        api.agents[key]={'key':key,'name':AGENT_NAME,'description':DESCRIPTION+' (provisioning incomplete)'}
        api.prompt[key]={'template':PROMPT};api.config[key]={'max_turns':27,'web_search':False}
        api.visibility[key]={'mcp':None,'skill':[]}
        api.servers=[{**SPEC,'id':10,'enabled':False}]
        result=install(api,'private-token',agent_key=key)
        self.assertTrue(result['recovered_incomplete']);self.assertFalse(result['created'])
        self.assertEqual(api.prompt[key]['template'],PROMPT);self.assertEqual(api.config[key]['max_turns'],27)
        self.assertEqual(api.visibility[key]['mcp'],[20]);self.assertFalse(api.servers[0]['enabled'])
        self.assertEqual(api.servers[1]['name'],'analysis_lab_performance')
        self.assertEqual(api.agents[key]['description'],DESCRIPTION)
    def test_pending_performance_owner_prompt_or_bindings_never_overwritten(self):
        from install_analysis_agent import NAME as AGENT_NAME
        for prompt,visibility in (('owner-edited',{'mcp':[],'skill':[]}),(PROMPT,{'mcp':[42],'skill':[]})):
            api=FakeAPI();key='binary_mobile_performance'
            api.agents[key]={'key':key,'name':AGENT_NAME,'description':DESCRIPTION+' (provisioning incomplete)'}
            api.prompt[key]={'template':prompt};api.visibility[key]=visibility.copy()
            with self.assertRaises(ValueError):install(api,'private-token',agent_key=key)
            self.assertEqual(api.prompt[key]['template'],prompt);self.assertEqual(api.visibility[key],visibility);self.assertEqual(api.servers,[])

    def test_existing_skill_names_are_preserved(self):
        api=FakeAPI(); api.visibility['worker']={'mcp':[5],'skill':['existing-skill']}
        register(api,'private-token',agents=('worker',))
        self.assertEqual(api.visibility['worker'],{'mcp':[5,10],'skill':['existing-skill']})
    def test_owner_disabled_mcp_stays_disabled(self):
        api=FakeAPI(); api.servers=[{**SPEC,'id':10,'enabled':False}]
        with self.assertRaises(ValueError): register(api,'private-token')
        self.assertFalse(api.servers[0]['enabled'])

if __name__=='__main__': unittest.main()
