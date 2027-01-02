import test from 'node:test'
import assert from 'node:assert/strict'
import { counts, matchesPolicy, resolvedTarget } from '../src/routing.ts'
import { matchesHit } from '../src/topology.ts'

const rule = {name:'Workspace', enabled:true, process:['my-editor'], processRegex:[], ispProcessRegex:[],
  suffix:['docs.invalid'],domain:[],regex:[],cidr:[],inbound:[],network:'',ports:[],target:'linked'}

test('overview counts enabled rules using the selected exit and retains OC separately',()=>{
  const routing={linked:'isp',rules:[rule,{...rule,target:'oc'},{...rule,target:'normal',enabled:false}]}
  const plan={routing,apps:[{enabled:true,target:'direct'}],domains:[],baseRules:[]}
  assert.deepEqual(counts(plan),{normal:0,isp:1,direct:1,oc:1,rules:0,block:0})
  routing.linked='normal'
  assert.equal(resolvedTarget(rule,routing),'normal')
  assert.equal(counts(plan).normal,1)
  assert.equal(counts(plan).isp,0)
})
test('policy lookup includes subdomains and process names without leaking into similar suffixes',()=>{
  assert.ok(matchesPolicy(rule,'www.docs.invalid'))
  assert.ok(matchesPolicy(rule,'my-editor'))
  assert.equal(matchesPolicy(rule,'fakedocs.invalid'),false)
})
test('topology focus cannot point to an unrelated row after policy reorder',()=>{
  const hit={source:'policy',index:1,title:rule.name}
  const row={source:'policy',index:1,value:rule.name}
  assert.ok(matchesHit(row,hit))
  assert.equal(matchesHit({...row,index:2},hit),false)
  assert.equal(matchesHit({...row,value:'another'},hit),false)
})
