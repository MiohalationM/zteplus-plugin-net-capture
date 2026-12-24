'use strict'
const $ = id => document.getElementById(id)
const node = (tag, text) => {
  const el = document.createElement(tag)
  el.textContent = text
  return el
}
const api = async (path, body) => {
  const r = await fetch('api/' + path, body ? {
    method:'POST', headers:{'Content-Type':'application/json','X-Capture':'1'}, body:JSON.stringify(body)
  } : {})
  if (!r.ok) throw new Error(await r.text())
  return r.json()
}
const fail = e => { $('error').textContent = e.message }
let rows = [], session = -1, page = 0, selected = 0, pending = false, timer
const options = async () => {
  const data = await api('options')
  const iface = $('Iface').value
  $('Iface').replaceChildren(...data.Ifaces.map(x => new Option(x,x)))
  $('Iface').value = data.Ifaces.includes(iface) ? iface : data.Ifaces[0]
  const current = $('devices').value
  $('devices').replaceChildren(new Option('全部设备',''))
  for (const d of Object.values(data.Devices)) {
    $('devices').add(new Option([d.Name,d.IP,d.MAC].filter(Boolean).join(' · '),d.IP))
  }
  $('devices').value = current
}
$('devices').onchange = () => { $('Client').value = $('devices').value }
$('Client').oninput = () => { $('devices').value = '' }
for (const p of ['TCP','UDP','ICMP','ICMPv6','DNS','TLS','QUIC','HTTP','ARP','DHCP','mDNS','SSDP']) $('proto').add(new Option(p,p))
const table = (id, headings, data, click) => {
  const root = $(id)
  if (!data.length) { root.replaceChildren(node('p','暂无匹配数据')); return }
  const t = document.createElement('table')
  const h = t.createTHead().insertRow()
  headings.forEach(v => h.append(node('th',v)))
  const body = t.createTBody()
  for (const values of data) {
    const tr = body.insertRow()
    for (const v of values) tr.insertCell().textContent = v
    if (values.at(-1)) tr.lastChild.className = 'issue'
    if (click) {
      tr.tabIndex = 0
      tr.classList.toggle('active',selected === values[0])
      tr.onclick = () => click(values[0])
      tr.onkeydown = e => { if (e.key === 'Enter') tr.click() }
    }
  }
  root.replaceChildren(t)
}
async function detail(id) {
  selected = id
  render()
  const p = await api('detail?id='+id+'&session='+session)
  if (selected !== id) return
  $('tree').replaceChildren()
  const layer = (title, text) => {
    const d = document.createElement('details')
    d.open = true
    d.append(node('summary',title),document.createTextNode(text))
    $('tree').append(d)
  }
  layer('#'+id+' · '+p.Wire+' B', p.At+' · '+p.Iface+' '+p.Dir)
  layer('Ethernet II'+(p.VLAN>=0?' · VLAN '+p.VLAN:''),p.SM+' → '+p.DM)
  layer(p.Version?'IPv'+p.Version:'ARP',p.Src+' → '+p.Dst)
  if (p.Transport) layer(p.Transport, (p.Transport==='ICMP'?'':p.SP+' → '+p.DP)+' '+p.Flags+
    (p.Transport==='TCP'?'\nSeq '+p.Seq+' · Ack '+p.Ack+' · Window '+p.Window:''))
  if (p.Info || p.Issue || p.RTT) layer(p.Proto,[p.Domain,p.Info,p.Issue,p.RTT && 'RTT '+p.RTT].filter(Boolean).join('\n'))
  $('hex').textContent = p.Hex
}
function render() {
  const device = $('device').value.toLowerCase(), domain = $('domain').value.toLowerCase(), proto = $('proto').value
  const list = rows.filter(p => (!proto || proto===p.Proto || proto===p.Transport) &&
    (!device || [p.Device,p.SM,p.DM,p.Src,p.Dst].join(' ').toLowerCase().includes(device)) &&
    (p.Domain || '').toLowerCase().includes(domain) && (!$('bad').checked || p.Issue))
  $('hits').textContent = list.length+' 包匹配'
  if (!$('overview').hidden) {
    const by = new Map()
    for (const p of list) {
      if (!by.has(p.Device)) by.set(p.Device,{n:0,b:0,domains:new Set(),protos:new Map(),issues:0})
      const a = by.get(p.Device)
      a.n++; a.b += p.Wire
      if (p.Domain) a.domains.add(p.Domain)
      a.protos.set(p.Proto,1+(a.protos.get(p.Proto)||0))
      if (p.Issue) a.issues++
    }
    table('overview',['设备','包数','KiB','活跃域名','协议分布','异常'],[...by].sort((a,b)=>b[1].n-a[1].n).map(([k,a])=>
      [k,a.n,(a.b/1024).toFixed(1),[...a.domains].join(' · ')||'—',[...a.protos].map(([k,v])=>k+' '+v).join(' / '),a.issues]))
    return
  }
  const pages = Math.max(1,Math.ceil(list.length/100))
  page = Math.max(0,Math.min(page,pages-1))
  $('page').textContent = (page+1)+' / '+pages
  $('prev').disabled = !page
  $('next').disabled = page+1>=pages
  table('packets',['#','时间','设备','源 → 目的','协议','字节','摘要','异常'],
    list.slice(page*100,page*100+100).map(p=>[p.ID,p.At.slice(11,23),p.Device,p.Src+' → '+p.Dst,p.Proto,p.Wire,
      [p.Flags,p.Domain,p.Info,p.RTT].filter(Boolean).join(' '),p.Issue]),id=>detail(id).catch(fail))
}
for (const id of ['device','domain','proto','bad']) $(id).oninput = () => { page=0;render() }
$('prev').onclick = () => { page--;render() }
$('next').onclick = () => { page++;render() }
for (const id of ['radar','inspect']) $(id).onclick = () => {
  $('overview').hidden = id==='inspect'
  $('analyzer').hidden = id==='radar'
  for (const b of ['radar','inspect']) $(b).classList.toggle('primary',id===b)
  render()
}
async function poll() {
  if (pending) return
  pending=true
  let delay=1500
  try {
    const s=await api('packets?session='+session+'&after='+(rows.at(-1)?.ID||0))
    const changed = session!==s.Session
    if (changed) {
      session=s.Session;rows=[];page=0;selected=0
      $('tree').textContent='选择一个包查看协议层';$('hex').textContent=''
      if (s.Running) for (const [k,v] of Object.entries(s.Config)) {
        const el = $(k)
        if (!el) continue
        if (typeof v==='boolean') el.checked=v
        else el.value=v||''
      }
    }
    rows=rows.filter(p=>p.ID>=s.First).concat(s.Rows)
    $('state').textContent=s.Running?'抓包中':s.Reason||'空闲'
    $('state').className='badge '+(s.Running?'green':'muted')
    $('controls').disabled=$('start').disabled=$('clear').disabled=s.Running
    $('stop').disabled=!s.Running
    $('summary').textContent=s.Count+' 包 · '+(s.Bytes/1048576).toFixed(2)+' MiB · '+s.Issues+' 次异常'
    if (changed || s.Rows.length) render()
    if (s.Rows.length===250) delay=60
    else if (s.Running) delay=900
    else if (changed || s.Rows.length) await options()
  } catch(e) { fail(e) }
  finally { pending=false;clearTimeout(timer);timer=setTimeout(poll,delay) }
}
async function action(name, data={}) {
  $('error').textContent=''
  try { await api(name,data);await poll() } catch(e) { fail(e) }
}
$('capture').onsubmit = event => {
  event.preventDefault()
  const data={}
  for (const id of ['Iface','Client','Protocol','Keyword','Dir']) data[id]=$(id).value.trim()
  for (const id of ['Port','Seconds','MiB','Limit']) data[id]=Number($(id).value)
  for (const id of ['Notify','Errors']) data[id]=$(id).checked
  action('start',data)
}
for (const id of ['stop','clear']) $(id).onclick=()=>action(id)
options().catch(fail).finally(poll)
