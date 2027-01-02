import test from 'node:test'
import assert from 'node:assert/strict'
import { byteSize, ranking, channelTotals } from '../src/usage.ts'

function sample(app,host,channel,up,down){
  return {app,host,channel,up,down,total:up+down}
}
const rows=[
  sample('browser','a.example','proxy',10,150),
  sample('browser','a.example','direct',20,250),
  sample('browser','b.example','isp',12,8),
  sample('editor','a.example','oc',300,0),
  sample('','', 'unattributed',0,9),
  sample('','10.0.0.3','direct',10,0),
]
test('rank each app once across channels, and drill into sites',()=>{
  const apps=ranking(rows,'app','all','total')
  assert.equal(apps.length,4)
  assert.equal(apps[0].name,'browser')
  assert.equal(apps[0].total,450)
  assert.deepEqual(apps[0].breakdown,{proxy:160,direct:270,isp:20})
  const sites=ranking(apps[0].rows,'host','all','total')
  assert.equal(sites[0].total,430)
  assert.equal(sites[1].name,'b.example')
  assert.equal(ranking(rows,'app','all','up')[0].name,'editor')
})
test('site / channel filters, app lookup and totals count each byte once',()=>{
  const sites=ranking(rows,'host','all','total','A.Example')
  assert.equal(sites[0].total,730)
  assert.equal(ranking(sites[0].rows,'app','all','total').length,2)
  assert.equal(ranking(rows,'host','proxy','total')[0].total,160)
  assert.equal(ranking(rows,'host','all','total','editor')[0].total,300)
  assert.deepEqual(channelTotals(rows),{proxy:160,direct:280,isp:20,oc:300,unknown:0,unattributed:9})
  assert.equal(byteSize(0),'0 B')
  assert.equal(byteSize(1024**3),'1.0 GiB')
})
