(() => {
  'use strict';
  const root=document.getElementById('intelligence');
  if(!root) return;
  const el=id=>document.getElementById('intel-'+id);
  const endpoint='/api/v1/easm/assets/'+encodeURIComponent(root.dataset.asset)+'/intelligence';
  let graph=null, cy=null, selected=null, generation=0;
  const text=(tag,value,parent,cls)=>{const n=document.createElement(tag);n.textContent=value;if(cls)n.className=cls;parent.append(n);return n;};
  const time=value=>!value||value.startsWith('0001-')?'Unknown':new Date(value).toLocaleString();
  async function request(path,options={}) {
    const response=await fetch(path,{credentials:'same-origin',...options});
    let data;try{data=await response.json();}catch{throw new Error('Unable to read the server response.');}
    if(!response.ok){const error=new Error(data.error||'Request failed.');error.status=response.status;throw error;}
    return data;
  }
  function detail(id){
    if(!graph)return;selected=id;
    const entity=graph.entities.find(n=>n.id===id);if(!entity)return;
    const panel=el('detail');panel.replaceChildren();
    text('h3',entity.label,panel);text('p',entity.kind+' · '+entity.resolution,panel);
    const dl=text('dl','',panel);text('dt','Identifier',dl);text('dd',entity.value,dl);
    const related=graph.relationships.filter(r=>r.subject===id||r.object===id);
    const ids=new Set(related.map(r=>r.id));
    const observations=graph.observations.filter(o=>ids.has(o.relationship_id));
    text('h4','Provider indications',panel);
    const findings=graph.findings.filter(f=>f.entity_id===id||f.cve===entity.value);
    if(!findings.length)text('p','None recorded for this entity.',panel);
    for(const f of findings){text('p',f.cve+' — '+f.status,panel,'intel-indicated');}
    text('h4','Relationships and observations',panel);
    if(!observations.length)text('p','No relationship observations recorded.',panel);
    for(const o of observations){
      const rel=related.find(r=>r.id===o.relationship_id), evidence=graph.evidence.find(e=>e.id===o.evidence_id);
      const name=id=>graph.entities.find(n=>n.id===id)?.label||id;
      const article=text('article','',panel);
      text('p',name(rel.subject)+' → '+rel.predicate+' → '+name(rel.object),article);
      text('p',o.provider+' · '+o.confidence,article);
      text('p','Provider observation: '+time(o.observed_at),article);
      text('p','Original retrieval: '+time(o.retrieved_at),article);
      if(evidence){
        text('p','Imported into graph: '+time(evidence.imported_at),article);
        text('p','Source: '+evidence.source,article);
        text('p','Attribution: '+evidence.attribution,article);
        text('p','Evidence hash: '+evidence.hash,article);
        text('p','Parser: '+evidence.parser_version,article);
        text('p','Retention: '+evidence.raw_state+' · '+evidence.rights,article);
      }
      for(const [key,value] of Object.entries(o.attributes||{}))text('p',key+': '+value,article);
    }
    for(const b of el('entities').querySelectorAll('button'))b.setAttribute('aria-pressed',String(b.dataset.id===id));
    if(cy){cy.elements().unselect();cy.getElementById(id).select();}
  }
  function filter(){
    if(!graph)return;
    const query=el('search').value.toLowerCase(),list=el('entities');list.replaceChildren();
    const matches=new Set(graph.entities.filter(n=>(n.label+' '+n.value+' '+n.kind).toLowerCase().includes(query)).map(n=>n.id));
    for(const n of graph.entities){if(!matches.has(n.id))continue;const b=text('button',n.kind+' · '+n.label,list);b.dataset.id=n.id;b.setAttribute('aria-pressed',String(n.id===selected));b.onclick=()=>detail(n.id);}
    if(cy){cy.nodes().forEach(n=>n.style('opacity',matches.has(n.id())?1:.15));}
  }
  function draw(){
    if(cy)cy.destroy();
    cy=cytoscape({container:el('canvas'),elements:[...graph.entities.map(n=>({data:{id:n.id,label:n.label,kind:n.kind}})),...graph.relationships.map(r=>({data:{id:r.id,source:r.subject,target:r.object,label:r.predicate}}))],
      style:[{selector:'node',style:{'label':'data(label)','background-color':'#9ba5ad','color':'#f2f0e6','font-size':10,'text-wrap':'wrap','text-max-width':120,'text-valign':'bottom','text-margin-y':6,'width':26,'height':26}},
        {selector:'node[kind="CoreAsset"]',style:{'shape':'round-rectangle','background-color':'#e8e4d5','width':38,'height':38}},
        {selector:'node[kind="Service"]',style:{'shape':'rectangle'}},{selector:'node[kind="Hostname"],node[kind="Domain"]',style:{'shape':'diamond'}},
        {selector:'node[kind="Vulnerability"]',style:{'shape':'triangle','background-color':'#f5a623'}},
        {selector:'node:selected',style:{'border-width':3,'border-color':'#fff'}},
        {selector:'edge',style:{'label':'data(label)','font-size':7,'color':'#aaa99c','line-color':'#66665a','target-arrow-color':'#66665a','target-arrow-shape':'triangle','curve-style':'bezier','width':1,'text-rotation':'autorotate'}}],
      layout:{name:'cose',animate:false,randomize:false,nodeRepulsion:12000,padding:45}});
    cy.on('tap','node',event=>detail(event.target.id()));
    filter();if(selected&&graph.entities.some(n=>n.id===selected))detail(selected);
    else{selected=null;el('detail').replaceChildren();text('p','Select an entity to inspect its observations and sources.',el('detail'));}
    el('counts').textContent=graph.entities.length+' entities · '+graph.observations.length+' observations · '+graph.evidence.length+' evidence records';
  }
  async function load(refreshHistory=false){
    const ticket=++generation;
    try{
      const snapshot=refreshHistory?'':el('history').value;
      const data=await request(endpoint+(snapshot?'?snapshot='+encodeURIComponent(snapshot):''));
      if(ticket!==generation)return;graph=data;
      if(refreshHistory){el('history').replaceChildren();const all=text('option','All saved history',el('history'));all.value='';for(const s of graph.snapshots){const opt=text('option',time(s.imported_at),el('history'));opt.value=s.id;}}
      draw();el('status').textContent='Saved evidence loaded. Historical claims may disagree; provider indications remain unvalidated.';return true;
    }catch(error){if(ticket!==generation)return;el('status').textContent=error.status===404?'No saved graph yet. Capture the existing record to begin.':error.message;}
  }
  el('capture').onclick=async()=>{
    el('capture').disabled=true;el('status').textContent='Capturing saved evidence…';
    try{const result=await request(endpoint,{method:'POST',headers:{'X-ZDS-Intelligence':'snapshot','X-CSRF-Token':root.dataset.csrf}});const loaded=await load(true);if(loaded)el('status').textContent=result.created?'Snapshot captured. No external requests were made.':'This record is already captured. No duplicate observations were added.';}catch(error){el('status').textContent=error.message;}finally{el('capture').disabled=false;}
  };
  el('history').onchange=()=>load();el('search').oninput=filter;
  el('fit').onclick=()=>{if(cy)cy.fit(undefined,45);};
  new ResizeObserver(()=>{if(cy){cy.resize();cy.fit(undefined,45);}}).observe(el('canvas'));
  load(true);
})();
