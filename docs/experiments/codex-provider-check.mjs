// Run with Node.js 22+ and an absolute path to the installed Codex CLI.
// Two disposable app-servers share an empty temporary CODEX_HOME. No login,
// credential lookup or model invocation is requested. Only metadata is reported.
import { spawn } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync, mkdirSync, renameSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { createInterface } from 'node:readline'
import assert from 'node:assert/strict'

const cli = process.argv[2]
if (!cli || !isAbsolute(cli)) throw Error('Provide an absolute path to codex.exe')
const root = mkdtempSync(join(tmpdir(), 'netdock-provider-'))
const home = join(root,'config')
mkdirSync(home)
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) =>
  /^(SystemRoot|WinDir|ComSpec|Path|Temp|Tmp|PATHEXT|SystemDrive|PROCESSOR_ARCHITECTURE|USERNAME)$/i.test(k)))
Object.assign(env, {
  CODEX_HOME:home, USERPROFILE:root, HOME:root, LOCALAPPDATA:root, APPDATA:root,
  HTTP_PROXY:'http://127.0.0.1:1', HTTPS_PROXY:'http://127.0.0.1:1', ALL_PROXY:'http://127.0.0.1:1',
})
const config = [
  'model_provider = "mock_company"',
  'cli_auth_credentials_store = "file"',
  'check_for_update_on_startup = false',
  '[analytics]', 'enabled = false',
  '[model_providers.mock_company]', 'name = "Mock company"',
  'base_url = "http://127.0.0.1:1/v1"', 'wire_api = "responses"', 'requires_openai_auth = false',
].join('\n')
const file = join(home,'config.toml')
const clients = new Set()
async function client() {
  const proc = spawn(cli,['app-server','--stdio'],{cwd:root,env,windowsHide:true,stdio:['pipe','pipe','ignore']})
  const done = new Promise(resolve => proc.once('exit',resolve))
  const waiting = new Map()
  let id=0
  const connection = {close:async()=>{
    if(proc.exitCode===null)proc.stdin.end()
    const timer=setTimeout(()=>proc.kill(),2200)
    await done
    clearTimeout(timer)
    clients.delete(connection)
  }}
  clients.add(connection)
  createInterface({input:proc.stdout}).on('line',line=>{
    let m
    try { m=JSON.parse(line) } catch { return }
    if (m.method || !waiting.has(m.id)) return
    waiting.get(m.id)(m)
    waiting.delete(m.id)
  })
  function send(data){proc.stdin.write(JSON.stringify(data)+'\n')}
  function call(method,params={}){
    const key=++id
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(Error(method+' no response')),10000)
      waiting.set(key,m=>{
        clearTimeout(timer)
        if(m.error)reject(Error(method+' '+m.error.code+' '+String(m.error.message).slice(0,150)))
        else resolve(m.result)
      })
      send({method,id:key,params})
    })
  }
  await call('initialize',{clientInfo:{name:'netdock_mock',title:'NetDock provider check',version:'0.1'},capabilities:{experimentalApi:false}})
  send({method:'initialized'})
  return {...connection, async state(label){
    const {data,canChangeDefault,defaultProviderId}=await call('modelProvider/list')
    if(data.some(d=>!['mock_company','openai'].includes(d.id))) throw Error('Other providers present, stopped')
    if(!data.some(d=>d.id==='mock_company'))throw Error('Isolated test config missing')
    console.log(label,JSON.stringify({canChangeDefault,defaultProviderId,count:data.length}))
    return defaultProviderId
  },select:providerId=>call('modelProvider/default/set',{providerId}),
  async requirements(label) {
    const {requirements}=await call('configRequirements/read')
    console.log(label,'allowedLoginMethods:',JSON.stringify(requirements?.allowedLoginMethods ?? null))
    return requirements?.allowedLoginMethods ?? null
  },
  async observeNewThread(label) {
    // No turn/start is sent. Never print thread IDs or client configuration.
    try {
      const result=await call('thread/start',{ephemeral:true,cwd:root,approvalPolicy:'never',sandbox:'read-only'})
      if (!['mock_company','openai'].includes(result.modelProvider)) throw Error('unexpected provider')
      console.log(label,result.modelProvider)
      return result.modelProvider
    } catch (err) { console.log(label,'unverified',err.message) }
  }}
}
try {
  writeFileSync(file,config+'\n')
  const a=await client(),b=await client()
  await a.state('A initial')
  await a.requirements('A original policy')
  await b.state('B initial')
  assert.equal(await b.observeNewThread('B new thread before switch'),'mock_company')
  await a.select('openai')
  await a.state('A selected OpenAI')
  await b.state('B after A write')
  await new Promise(resolve=>setTimeout(resolve,1800))
  await b.state('B after wait')
  assert.equal(await b.observeNewThread('B new thread after switch'),'openai')
  await b.close()
  const c=await client()
  await c.state('C fresh process')
  await a.select('mock_company')
  await a.state('A switched back')
  await c.state('C after return')
  assert.equal(await c.observeNewThread('C new thread after return'),'mock_company')
  await a.close()
  await c.close()
  writeFileSync(file, 'forced_login_method = "api"\n'+config+'\n')
  const d=await client()
  await d.state('D with API-only login restriction')
  assert.deepEqual(await d.requirements('D API-only'),['api'])
  try { await d.select('openai'); await d.state('D provider selection, not login') } catch(e) { console.log(e.message) }
  assert.deepEqual(await d.requirements('D after choosing OpenAI'),['api'])
  await d.close()
  // The desktop manager replaces the user TOML atomically, without a login RPC
  // in API mode. Confirm a long-lived server also observes this type of edit.
  function replace(text) {
    writeFileSync(file+'.next',text)
    renameSync(file+'.next',file)
  }
  const api = 'forced_login_method = "api"\n'+config+'\n'
  replace(api)
  const e=await client()
  assert.equal(await e.observeNewThread('E API config'),'mock_company')
  replace('model_provider = "openai"\ncli_auth_credentials_store = "file"\ncheck_for_update_on_startup = false\n[analytics]\nenabled = false\n')
  await e.requirements('E after subscription TOML')
  assert.equal(await e.observeNewThread('E after subscription TOML'),'openai')
  await new Promise(resolve=>setTimeout(resolve,2500))
  await e.requirements('E following thread start and delay')
  const f=await client()
  await f.requirements('Fresh client with subscription TOML')
  assert.equal(await f.observeNewThread('Fresh subscription thread'),'openai')
  replace(api)
  await e.requirements('E after restoring API TOML')
  assert.equal(await e.observeNewThread('E after restoring API TOML'),'mock_company')
  await f.requirements('F after returning from subscription to API')
  assert.equal(await f.observeNewThread('F restored API thread'),'mock_company')
} finally {
  await Promise.all(Array.from(clients,c=>c.close()))
  rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:300})
}
