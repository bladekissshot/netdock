// Mock browser leg only. Does not open a sign-in page or handle any login data.
// Usage: node docs/experiments/codex-browser-check.mjs <playwright-core-dir> <chrome.exe> <port>
import {createRequire} from 'node:module'
import {createServer} from 'node:http'
import {once} from 'node:events'
import {resolve,join} from 'node:path'
import {readFileSync} from 'node:fs'
import {isIP} from 'node:net'
import assert from 'node:assert/strict'
const [modulePath,executablePath,rawPort]=process.argv.slice(2)
const {chromium}=createRequire(import.meta.url)(resolve(modulePath))
const port=Number(rawPort)
const configDir=join(process.env.LOCALAPPDATA,'app.netdock.desktop','singbox')
const plan=JSON.parse(readFileSync(join(configDir,'plan.json'),'utf8'))
assert(port===plan.ispPort && port>0 && port<=65535,'Check fixed listener port')
const profile=JSON.parse(readFileSync(join(configDir,'profile.json'),'utf8'))
const expected=profile.nodes.find(node=>node.id===profile.landing)?.outbound?.server
assert(isIP(expected),'Missing ISP reference IP')
const trace='https://www.cloudflare.com/cdn-cgi/trace'
const server=createServer((req,res)=>{
  if(req.url==='/start'){res.writeHead(302,{Location:trace});res.end();return}
  if(req.url==='/callback'){res.end('Mock callback received');return}
  res.writeHead(404);res.end()
})
server.listen(0,'127.0.0.1')
await once(server,'listening')
const local='http://127.0.0.1:'+server.address().port
const launch=p=>chromium.launch({executablePath,headless:true,proxy:{server:'http://127.0.0.1:'+p,bypass:'localhost,127.0.0.1'},args:['--disable-quic','--disable-background-networking','--disable-sync','--disable-extensions','--no-first-run']})
let browser
try{
  browser=await launch(port)
  const page=await browser.newPage()
  page.setDefaultTimeout(12000)
  const requests=[]
  page.on('request',req=>{if(req.isNavigationRequest())requests.push(new URL(req.url()).hostname)})
  for(let i=0;i<2;i++){
    await page.goto(local+'/start')
    const body=await page.locator('body').innerText()
    const ip=body.match(/^ip=(.+)$/m)?.[1]?.trim()
    const country=body.match(/^loc=(.+)$/m)?.[1]?.trim()
    console.log('public navigation',i+1,'fixed IP:',ip===expected,'JP:',country==='JP')
    assert(ip===expected && country==='JP','No verified ISP exit')
    await page.goto(local+'/callback')
    assert((await page.locator('body').innerText()).includes('Mock callback received'))
  }
  console.log('loopback callbacks OK; navigation count:',requests.length)
  await browser.close()
  browser=undefined
  const closedPort=server.address().port
  await new Promise(done=>server.close(done))
  browser=await launch(closedPort)
  const second=await browser.newPage()
  let refused=false
  try{await second.goto(trace,{timeout:12000})}
  catch(e){refused=/ERR_PROXY_CONNECTION_FAILED|ERR_TUNNEL_CONNECTION_FAILED/.test(e.message)}
  console.log('unavailable proxy rejected browser navigation:',refused)
  assert(refused,'Browser proxy outage not verified')
}finally{
  if(browser)await browser.close()
  if(server.listening)server.close()
}
