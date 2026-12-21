'use strict'
const $=s=>document.querySelector(s), all=s=>document.querySelectorAll(s)
let token='',tab='Cases',offset=0,account,record,generation=0
const el=(tag,text='',cls='')=>{
  const n=document.createElement(tag)
  n.textContent=text;n.className=cls
  return n
}
const stamp=t=>new Date(t*1000).toLocaleString()
function button(label,fn){
  const b=el('button',label)
  b.type='button';b.onclick=fn
  return b
}
const modal=$('dialog')
function error(e){
  $(modal.open?'#issue':'#error').textContent=e.message
}
async function api(path,data){
  const r=await fetch(path,{method:data?'POST':'GET',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(data)})
  const body=await r.json().catch(()=>({error:'Server error '+r.status}))
  if(!r.ok)throw Error(body.error||'Request failed')
  return body
}
function row(items,head=false){
  const tr=el('tr')
  for(const item of items){
    const cell=el(head?'th':'td')
    if(item instanceof Node)cell.append(item)
    else cell.textContent=item??'—'
    tr.append(cell)
  }
  $(head?'thead':'tbody').append(tr)
}
async function refresh(){
  const seq=++generation
  $('#error').textContent=''
  try{
    const q=encodeURIComponent($('#filters input').value)
    const args='?offset='+offset+'&q='+q
    const data=await api('/overview'+(tab==='Cases'?args+'&state='+$('#filters select').value:''))
    const extra=tab==='Cases'?data:await api(({Events:'/search'+args,Audit:'/audit',Delivery:'/deliveries'})[tab])
    if(seq!==generation)return
    account=data
    $('#board').hidden=$('nav').hidden=$('#logout').hidden=false
    $('#login').hidden=true
    $('#user').textContent=data.actor+' / '+data.role
    $('#env').textContent='OPERATIONS'+'  ·  '+new Date().toLocaleTimeString()
    $('#heading').textContent=({Cases:'Incident queue',Events:'Event explorer',Audit:'Audit trail',Delivery:'Delivery health'})[tab]
    all('nav button').forEach(b=>{
      b.hidden=(data.role==='viewer'&&b.dataset.tab!=='Cases')||(b.dataset.tab==='Delivery'&&data.role!=='admin')
      b.classList.toggle('active',b.dataset.tab===tab)
    })
    $('#stats').replaceChildren()
    if(data.stats.disk){
      const card=el('article')
      card.append(el('small','Disk used'),el('b',data.stats.disk,parseInt(data.stats.disk)>=90?'critical':''))
      $('#stats').append(card)
    }
    for(const [k,title] of Object.entries({events:'Events',hosts:'Hosts',open:'Open',critical:'Critical',overdue:'Past 1h SLA',mttr:'Mean fix · min',pending:'Queued',failed:'Failed'})){
      const card=el('article'),value=data.stats[k]
      card.append(el('small',title),el('b',value??'—',value&&['critical','overdue','failed'].includes(k)?'critical':''))
      $('#stats').append(card)
    }
    $('#sources').replaceChildren(el('small','TOP SOURCES'))
    data.sources.forEach(x=>$('#sources').append(el('span',x.source+'  ·  '+x.hits)))
    $('#filters').hidden=$('footer').hidden=!['Cases','Events'].includes(tab)
    $('#filters select').hidden=tab!=='Cases'
    $('#filters input').placeholder=tab==='Cases'?'Search title, entity, ID or owner':'Search ID, source, host, IP or signal'
    $('thead').replaceChildren();$('tbody').replaceChildren()
    $('#info').textContent=''
    $('#prev').disabled=!offset;$('#next').disabled=!extra.more
    $('#page').textContent='Page '+(1+offset/50)
    if(tab==='Cases'){
      row(['ID','Severity','Detection','Entity','Opened','Owner','Status',''],true)
      for(const c of data.cases)row(['#'+c.id,el('span',c.severity,'pill '+c.severity),c.title,c.entity,stamp(c.t),c.owner,c.closed?'Resolved':Date.now()/1000-c.t>3600?'Overdue':'Open',data.role==='viewer'?'':button('Inspect →',()=>inspect(c.id))])
    }else if(tab==='Events'){
      row(['Received','Source','Host','IP','Signal','Value','Event ID'],true)
      for(const e of extra.events)row([stamp(e.t),e.source,e.host,e.ip||'—',e.kind,e.n,e.id])
    }else if(tab==='Audit'){
      $('#info').textContent='Latest 200 actions'
      row(['Time','Actor','Action'],true)
      extra.entries.forEach(e=>row([stamp(e.t),e.actor,e.action]))
    }else{
      $('#info').textContent=extra.pending.map(x=>x.target+': '+x.count+' queued').join(' · ')||'No pending deliveries'
      row(['Failed at','Target','Reason','Action'],true)
      for(const e of extra.failed)row([stamp(e.failed),e.target,e.reason,button('Requeue',async()=>{
        try{await api('/retry/'+e.id,{});refresh()}catch(err){error(err)}
      })])
    }
    if(!$('tbody').children.length)row(['No matching records'])
  }catch(e){error(e);if(!account)token=''}
}
async function inspect(id,start=0){
  try{
    record=await api('/report/'+id+'?offset='+start)
    const c=record.incident
    $('#caseid').textContent='INCIDENT #'+id+'  ·  '+c.severity.toUpperCase()
    $('#title').textContent=c.title
    $('#description').textContent=[c.entity,c.tech,stamp(c.t),c.owner||'Unassigned',c.verdict||'Open'].filter(Boolean).join(' · ')
    $('#issue').textContent=''
    $('#history').replaceChildren()
    for(const h of record.timeline)$('#history').append(el('p',stamp(h.t)+' · '+h.actor+' · '+h.action+'\n'+h.note))
    $('#actions').replaceChildren(button('Export page · JSON',()=>{
      const a=el('a')
      a.href=URL.createObjectURL(new Blob([JSON.stringify(record,null,2)],{type:'application/json'}))
      a.download='case-'+id+'-'+start+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1500)
    }))
    if(!c.closed&&c.owner!==account.actor)$('#actions').append(button('Assign to me',()=>change('claim')))
    $('#note select').value=c.closed?'reopen':'note'
    all('#note option').forEach(op=>op.disabled=(op.value==='reopen')!==Boolean(c.closed))
    $('#ask label').hidden=!account.external
    $('#evidenceTitle').textContent='Linked evidence · '+record.total
    $('#evidence').replaceChildren()
    for(const item of record.evidence){
      const d=el('details')
      d.append(el('summary',item.event.source+' · '+item.event.kind+' · '+(item.verified?'Hash verified':'HASH MISMATCH'),item.verified?'':'critical'),el('pre',JSON.stringify(item,null,2)))
      $('#evidence').append(d)
    }
    $('#pages').replaceChildren()
    if(start)$('#pages').append(button('Previous evidence',()=>inspect(id,start-100)))
    if(record.total>start+100)$('#pages').append(button('More evidence',()=>inspect(id,start+100)))
    if(!modal.open){modal.showModal();modal.scrollTop=0}
  }catch(e){error(e)}
}
async function change(action,note='',verdict){
  const c=record.incident
  try{
    await api('/cases/'+c.id,{action,note,verdict,revision:c.revision})
    $('#note').reset();await inspect(c.id);refresh()
  }catch(e){error(e)}
}
$('#note').onsubmit=e=>{
  e.preventDefault()
  const v=$('#note select').value
  change(['note','reopen'].includes(v)?v:'resolve',$('textarea').value,v)
}
$('#ask').onsubmit=async e=>{
  e.preventDefault()
  const id=record.incident.id,box=$('#ask [type=checkbox]'),external=box.checked
  box.checked=false
  $('#answer').textContent='Checking case…'
  $('#ask button').disabled=true
  try{
    const a=await api('/ask/'+id,{question:$('#ask input').value,external})
    if(record?.incident.id===id)$('#answer').textContent=a.mode+' · '+a.answer
  }catch(err){$('#answer').textContent='';error(err)}finally{$('#ask button').disabled=false}
}
$('#dismiss').onclick=()=>modal.close()
modal.onclose=()=>{record=null;$('#note').reset();$('#ask').reset();$('#answer').textContent=''}
$('#login').onsubmit=e=>{e.preventDefault();token=$('#login input').value.trim();$('#login').reset();refresh()}
$('#logout').onclick=()=>location.reload()
$('#refresh').onclick=refresh
$('#filters').onsubmit=e=>{e.preventDefault();offset=0;refresh()}
$('#filters select').onchange=()=>{offset=0;refresh()}
$('#prev').onclick=()=>{offset=Math.max(0,offset-50);refresh()}
$('#next').onclick=()=>{offset+=50;refresh()}
all('nav button').forEach(b=>b.onclick=()=>{tab=b.dataset.tab;offset=0;$('#filters').reset();refresh()})
setInterval(()=>{if(account&&!modal.open&&!document.hidden)refresh()},30000)
