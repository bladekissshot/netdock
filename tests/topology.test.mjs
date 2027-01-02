import test from 'node:test'
import assert from 'node:assert/strict'
import { groupPaths, matchesHit, layout, center, totals, routeName } from '../src/topology.ts'

const rule = { title:'优先规则', detail:'site.invalid', kind:'suffix', index:3, source:'extra', target:'isp' }
const flow = { app:'browser', host:'a.site.invalid', port:'443', network:'TCP', inlet:'常规入口', up:10, down:42,
  rule, route:{kind:'isp',hops:['Front', 'Landing'],bypass:false} }

test('combine only identical connection paths and center shared nodes', () => {
  const paths = groupPaths([flow, {...flow}, {...flow, host:'b.site.invalid'}])
  assert.equal(paths.length, 2)
  assert.equal(paths[0].count, 2)
  assert.equal(paths[0].up, 20)
  assert.equal(paths[0].down, 84)
  assert.equal(flow.up, 10)
  const graph = layout(paths,{overrides:new Map()})
  for (const grouped of [graph.rules,graph.routes]) {
    assert.equal(grouped.size, 1)
    assert.equal(center(grouped.values().next().value,{top:0,bottom:8}), .5)
  }
})

test('a changed route or bypass keeps the old and new connections separate', () => {
  const bypass = {kind:'normal',hops:['Front'],bypass:true}
  const paths = groupPaths([flow,{...flow,route:bypass},{...flow,route:{...flow.route,hops:['New','Landing']}}])
  const graph = layout(paths,{overrides:new Map()})
  assert.equal(graph.rules.size, 3)
  assert.equal(graph.routes.size, 3)
  assert.equal(routeName(bypass),'ISP 转常规代理')
})

test('focus guards the rule identity and supports partial group evidence', () => {
  const row = {...rule,value:rule.detail,enabled:true}
  assert.ok(matchesHit(row,rule))
  for (const patch of [{index:4},{value:'elsewhere'},{source:'base'},{enabled:false},{target:'direct'}]) {
    assert.equal(matchesHit({...row,...patch},rule),false)
  }
  const group = {source:'base',slot:7,target:'isp'}
  assert.ok(matchesHit({...row,...group},group))
  assert.equal(matchesHit({...row,...group,slot:9},group),false)
  const app = {...rule,source:'app',kind:'app',detail:'chat.exe'}
  assert.ok(matchesHit({...app,value:'C:\\Apps\\chat.exe',enabled:true},app))
})

test('one canvas keeps every path under its exit, even across multiple levels of folding',()=>{
  const flows=Array.from({length:120},(_,i)=>({
    ...flow, host:i+'.invalid', route:{kind:['direct','normal','isp','vpn'][i%4],bypass:false,hops:[String(i%12)]},
    rule:{...rule,index:i%36,detail:'group-'+i%36},
  }))
  const paths=groupPaths(flows)
  const expansion={overrides:new Map()}
  const graph=layout(paths,expansion)
  assert.equal(graph.routes.size,4)
  assert.equal(graph.sources.length,4)
  assert.equal(totals(graph.sources.flatMap(n=>n.paths)).connections,120)
  assert.equal(graph.sources.every(n=>n.fold && n.paths.length===30),true)
  const expand = node => {
    expansion.overrides.set(node.fold.id,true)
    return layout(paths,expansion)
  }
  const more=expand(graph.sources[0])
  assert.equal(more.routes.size,6)
  const rules=expand(more.sources[0])
  assert.equal(rules.rules.size,8)
  const expanded=expand(rules.sources[0])
  assert.ok(expanded.sources.length>rules.sources.length)
  for (const state of [more,rules,expanded,layout(paths,{defaultOpen:true,overrides:new Map()})]) {
    assert.deepEqual(state.sources.flatMap(n=>n.paths),paths)
    for (const node of state.sources) {
      const parent=state.rules.get(node.rule)
      assert.ok(parent)
      assert.ok(state.routes.has(parent.exit))
    }
  }
  assert.equal(layout(paths,{defaultOpen:true,overrides:new Map()}).sources.length,120)
})

test('policy details belong to individual paths, expansion survives refresh and totals stay accurate',()=>{
  const flows=Array.from({length:12},(_,i)=>({...flow,host:i+'.example.org',
    rule:{source:'policy',index:0,title:'Group',detail:'host'+i}}))
  const expansion={overrides:new Map()}
  const group=layout(groupPaths(flows),expansion)
  assert.equal(group.rules.size,1)
  assert.equal(group.sources.length,1)
  expansion.overrides.set(group.sources[0].fold.id,true)
  const next=layout(groupPaths([...flows,flows[0]].reverse()),expansion)
  assert.equal(next.sources.length,12)
  assert.equal(totals(next.rules.values().next().value.paths).connections,13)
  assert.equal(center(next.rules.values().next().value,{top:0,bottom:11}),5.5)
  assert.equal(layout([],{overrides:new Map()}).sources.length,0)
})

test('scrolling a long branch keeps parents within their visible children',()=>{
  const view={top:42,bottom:48}
  assert.equal(center({first:0,last:150},view),45)
  assert.equal(center({first:0,last:44},view),43)
  assert.equal(center({first:45,last:100},view),46.5)
  assert.equal(center({first:0,last:6},view),6)
  assert.equal(center({first:95,last:110},view),95)
})
