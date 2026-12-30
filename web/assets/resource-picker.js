// Search terms never become a permission scope. Only an explicit catalog
// selection (or an unchanged legacy scope during a narrowing edit) can save.
export function resourceOptions(payload) {
  const seen = new Set();
  return (Array.isArray(payload?.items) ? payload.items : []).filter(row => {
    if (typeof row?.name !== 'string' || !row.name || row.name.length > 512 ||
      row.name !== row.name.trim() || /[*?\[\]\u0000-\u001f\u007f]/.test(row.name) || seen.has(row.name)) return false;
    seen.add(row.name);
    return true;
  }).slice(0, 50).map(row => ({
    name:row.name,
    label:typeof row.label==='string' && row.label.trim() ? row.label.slice(0,512) : row.name,
    ...(row.source==='existing' ? {previous:true} : {}),
    ...(row.source==='declared' ? {declared:true} : {}),
  }));
}

const hints={
  register_repositories_first:'这个 GitHub 应用还没有可选仓库。请到「平台管理 → 登记仓库」后再来选。',
  provider_inactive:'平台已暂停。请先到「平台管理」恢复连接。',
  catalog_access_denied:'平台未允许读取清单。请确认这个平台的凭据有读取仓库或软件包列表的权限。',
  catalog_unavailable:'暂时没读到平台清单，请稍后重试，或到「平台管理」检查连接。',
  inventory_unavailable:'上游没有提供可读取清单。可在「平台管理 → 登记可选资源」维护列表。',
  catalog_busy:'正在读取其他平台的资源，请稍后重试。',
  too_many_resources:'资源较多，输入名称的一部分可以缩小范围。',
};

export function createResourcePicker({load,onExpired,document: doc = globalThis.document}) {
  function el(tag, id, cls, text) {
    const node=doc.createElement(tag);
    if (id) node.id=id;
    if (cls) node.className=cls;
    if (text) node.textContent=text;
    return node;
  }
  const element=el('div','','modal-field resource-picker');
  const label=el('label','','','选择允许访问的资源');
  const shell=el('div','','resource-picker-input');
  const input=el('input','policy-resource-search');
  const toggle=el('button','policy-resource-toggle','','⌄');
  toggle.type='button'; toggle.tabIndex=-1; toggle.disabled=true;
  toggle.setAttribute('aria-label','展开可选资源'); toggle.setAttribute('aria-controls','policy-resource-options');
  shell.append(input,toggle);
  const list=el('ul','policy-resource-options','resource-picker-options');
  const selected=el('div','policy-resource-selected','resource-picker-selected');
  const status=el('p','policy-resource-status','resource-picker-status');
  const retry=el('button','policy-resource-retry','button subtle','重新读取资源');
  label.htmlFor=input.id;
  input.type='search'; input.autocomplete='off'; input.spellcheck=false; input.maxLength=160;
  input.placeholder='请先选择平台'; input.disabled=true;
  input.setAttribute('role','combobox'); input.setAttribute('aria-autocomplete','list'); input.setAttribute('aria-controls',list.id); input.setAttribute('aria-describedby',status.id);
  list.setAttribute('role','listbox'); list.setAttribute('aria-label','可选资源');
  status.setAttribute('role','status'); status.setAttribute('aria-live','polite');
  retry.type='button'; retry.hidden=true; list.hidden=true; selected.hidden=true;
  element.append(label,shell,list,selected,status,retry);

  let provider=null, found=[], chosen=null, open=false, active=-1, epoch=0, timer, request, query='';
  let suppressFocus=false, legacyName='';
  function sync() {
    list.hidden=!open || !found.length;
    input.setAttribute('aria-expanded',String(!list.hidden));
    toggle.setAttribute('aria-expanded',String(!list.hidden));
    toggle.setAttribute('aria-label',list.hidden?'展开可选资源':'收起可选资源');
    const id=!list.hidden && active>=0 ? list.children[active]?.id : '';
    if(id) input.setAttribute('aria-activedescendant',id);
    else input.removeAttribute('aria-activedescendant');
    for(let i=0;i<list.children.length;i++) {
      const item=list.children[i];
      item.classList.toggle('is-active',i===active);
      item.setAttribute('aria-selected',String(found[i]?.name===chosen?.name));
    }
    selected.hidden=!chosen;
    selected.textContent=chosen ? `${chosen.existing?'原有资源（仅保留或收紧权限）':'已选择'}：${chosen.name}` : '';
  }
  function shut() {open=false;active=-1;sync();}
  function choose(i) {
    if(!open || !found[i]) return;
    chosen={...found[i],existing:!!found[i].previous}; input.value=chosen.label;
    status.textContent=chosen.existing?'这是原有权限记录，未确认上游，只能保留或收紧当前规则。':chosen.declared?'管理员已登记此资源，实际访问仍需验证。':'已选定资源。现在可以勾选允许的操作。';
    suppressFocus=true;input.focus({preventScroll:true});suppressFocus=false;shut();
  }
  function paint() {
    list.replaceChildren(...found.map((row,i) => {
      const li=el('li',`policy-resource-option-${i}`,'',row.label);
      if(row.name!==row.label) li.append(el('span','','resource-picker-name',row.name));
      if(row.declared) li.append(el('span','','resource-picker-name','管理员登记，未验证实际访问'));
      if(row.previous) li.append(el('span','','resource-picker-name','曾在此平台授权，未核对上游清单'));
      li.setAttribute('role','option'); li.dataset.resourceName=row.name;
      li.addEventListener('mousedown',event=>event.preventDefault());
      li.addEventListener('click',()=>choose(i)); return li;
    }));
    sync();
  }
  function invalidate() { epoch++; clearTimeout(timer); request?.abort(); request=null; }
  function schedule(delay=0) {
    invalidate(); const seq=epoch;
    found=[]; active=-1; retry.hidden=true; paint();
    if(!provider) {status.textContent='请先选择平台。';return;}
    const id=provider.id, q=query;
    if(new TextEncoder().encode(q).length>160) {
      status.textContent='搜索词太长，请只输入名称的一部分。';
      return;
    }
    status.textContent='正在读取可选资源…';
    timer=setTimeout(async()=>{
      if(!element.isConnected || seq!==epoch) return;
      const controller=new AbortController(); request=controller;
      try {
        const data=await load(id,q,controller.signal);
        if(seq!==epoch || !element.isConnected) return;
        found=resourceOptions(data).filter(row=>!row.previous || row.name===legacyName); active=-1;
        // Initial edit may preserve an old scope only within the same rule.
        // Fresh resource choice, not a response arriving, lifts that restriction.
        paint();
        const hint=Object.hasOwn(hints,data?.reason) ? hints[data.reason] : '';
        status.textContent=found.length ? (data?.complete ? `${found.length} 项可选。` : `显示 ${found.length} 项。 ${hint || '可按名称搜索。'}`)
          : hint || (q ? '没找到匹配的资源。试试更短的关键词，或清空搜索查看可选项。'
            : (data?.complete ? '这个平台暂时没有可选资源。'
              : '这个平台未提供可读取的清单。请到「平台管理」检查连接或登记可选资源。'));
        retry.hidden=!['catalog_busy','catalog_unavailable','catalog_access_denied'].includes(data?.reason);
      } catch(error) {
        if(seq!==epoch || !element.isConnected || error?.name==='AbortError') return;
        if(error?.status===401) return onExpired?.();
        status.textContent='暂时无法读取资源，请重试。若仍不行，请到「平台管理」检查连接。';
        retry.hidden=false;
      } finally { if(request===controller) request=null; }
    },delay);
  }
  function reopen() {if(!provider || suppressFocus) return; open=true; sync();}
  toggle.addEventListener('mousedown',event=>event.preventDefault());
  toggle.addEventListener('click',()=>{
    if(open && found.length) return shut();
    input.focus({preventScroll:true});
    reopen();
  });
  input.addEventListener('focus',reopen); input.addEventListener('click',reopen);
  input.addEventListener('input',()=>{chosen=null; query=input.value.trim(); open=true; schedule(180);});
  input.addEventListener('keydown',event=>{
    if(event.isComposing || event.keyCode===229) return;
    const key=event.key;
    if(key==='Escape' && open) {event.preventDefault(); event.stopPropagation(); shut();return;}
    if(key==='Enter') {event.preventDefault(); if(open && active>=0) choose(active);return;}
    if(!['ArrowDown','ArrowUp','Home','End'].includes(key) || !found.length || (!open && (key==='Home'||key==='End'))) return;
    event.preventDefault(); reopen(); const last=found.length-1;
    active=key==='Home'?0:key==='End'?last:key==='ArrowDown'?(active+1)%(last+1):active<=0?last:active-1;
    sync(); list.children[active]?.scrollIntoView({block:'nearest'});
  });
  element.addEventListener('focusout',event=>{
    // Clicking an outside button may first move focus on pointer-down. If the
    // flowing list collapses at that moment, the centered dialog moves the
    // button out from under the mouse before its click can be delivered.
    const next=event.relatedTarget;
    const settle=()=>{if(element.isConnected && !element.contains(doc.activeElement)) shut();};
    if(next && !element.contains(next) && !next.matches(':focus-visible')) {
      const afterClick=()=>{clearTimeout(fallback);setTimeout(settle,0);};
      const fallback=setTimeout(()=>{doc.removeEventListener('click',afterClick,true);settle();},2000);
      doc.addEventListener('click',afterClick,{once:true,capture:true});
      return;
    }
    queueMicrotask(settle);
  });
  retry.addEventListener('click',()=>{input.focus({preventScroll:true});open=true;schedule();});
  return {
    element,
    setProvider(value,existing='') {
      provider=value; legacyName=existing; chosen=existing && value ? {name:existing,label:existing,existing:true} : null;
      const kind=value?.kind;
      const driver=value?.config?.driver;
      const noun=['genericgit','githubapp','oauth2git'].includes(kind)?'仓库'
        : kind==='vaultdyn'?'角色'
        : driver==='oci'?'镜像'
        : ['huggingface','modelscope'].includes(driver)?'模型仓库'
        : ['registry','npm'].includes(kind)?'软件包':'资源';
      label.textContent='选择允许访问的'+noun;
      query='';input.value=chosen?.label ?? '';input.disabled=!value;toggle.disabled=!value;
      input.placeholder=value?'点开选'+noun+'，也可搜索':'请先选择平台';
      shut();schedule();
    },
    selection:()=>chosen,
  };
}
