(()=> {
  const tag=document.currentScript;
  if(!tag?.dataset.site || window.watchdog?.loaded) return;
  const endpoint=tag.dataset.endpoint;
  const url=endpoint?new URL(endpoint,location.href):new URL('/v1/events',tag.src),site=tag.dataset.site;
  if(!/^https?:$/.test(url.protocol))return;
  const first_party=url.origin===location.origin&&new URL(tag.src).origin===location.origin||undefined;
  let last,queue=[],timer,ref="",search_query,utm_term;
  // Only accept a bounded term, never a referring URL or a site's own ?q=.
  function term(value){
    const v=value?.trim();
    if(v&&v.length<=80&&!/[\x00-\x1f\x7f-\x9f@/?#=&]/.test(v)&&v.replace(/\D/g,"").length<7)return v;
  }
  const terms=tag.hasAttribute("data-search-terms");
  if(terms)utm_term=term(new URLSearchParams(location.search).get("utm_term"));
  try{
    const r=new URL(document.referrer);
    ref=r.origin;
    if(terms&&r.protocol==="https:"&&ref!==location.origin&&!r.username&&!r.password){
      const host=r.hostname.replace(/^www\./,""),path=r.pathname;
      if((path==="/search"&&["google.com","google.co.uk","google.co.th","bing.com","search.brave.com"].includes(host))||
         (host==="duckduckgo.com"&&path==="/"))
        search_query=term(r.searchParams.get("q"));
      if(host==="search.yahoo.com"&&path==="/search")search_query=term(r.searchParams.get("p"));
    }
  }catch{}
  // One random ID per page, kept in memory only. Send cumulative foreground
  // seconds so later updates cover earlier sends without double counting.
  let view_id,start,visible,sent,checkpoint,timing;
  function sample(){
    if(!view_id)return;
    const ms=visible+(start==null?0:performance.now()-start);
    const seconds=Math.min(1800,Math.floor(ms/1000));
    if(seconds<=sent)return;
    sent=seconds;
    timing={view_id,visible_seconds:seconds};
  }
  function resume(){
    if(document.hidden||start!=null)return;
    start=performance.now();
    if(visible<15000)checkpoint=setTimeout(()=>{sample();flush()},15000-visible);
  }
  function pause(){
    if(start!=null){
      visible+=performance.now()-start;
      start=null;
      clearTimeout(checkpoint);
    }
    sample();flush(true);
  }
  function flush(hidden=false){
    clearTimeout(timer);timer=undefined;
    // Older collectors can ignore the optional field on a normal hit.
    if(timing){
      if(!queue.length)queue.push({});
      queue[0].timing=timing;
      timing=undefined;
    }
    if(!queue.length)return;
    // Beacons and custom proxies can drop headers. Preserve explicit overrides
    // in the batch too, without adding anything to a normal pageview.
    const disabled=tag.dataset.recording==='off'||window.watchdog?.recordingDisabled===true;
    const body=JSON.stringify({site,events:queue,first_party,recording_disabled:disabled||undefined});queue=[];
    try{if(hidden&&url.origin===location.origin&&navigator.sendBeacon?.(url,body))return}catch{}
    const headers=disabled&&(first_party||url.hostname==='t.watchdog.io')?{'Watchdog-Recording-Detection':'off'}:undefined;
    fetch(url,{method:'POST',body,headers,keepalive:true,credentials:'omit',referrerPolicy:'strict-origin'}).then(r=>{
      // Only same-origin proxies and the pinned collector may start replay.
      if(!disabled && r.status===202 && r.headers.get('watchdog-recording')==='check' && tag.dataset.recording!=='off'
          && !navigator.globalPrivacyControl && !window.watchdog?.recordingDisabled){
        const proxied=first_party && (tag.dataset.recording===undefined || tag.dataset.recording==='auto');
        if(!proxied && (url.origin!==new URL(tag.src).origin ||
          !['t.watchdog.io','localhost','127.0.0.1'].includes(url.hostname)))return;
        if(document.querySelector('script[type=module][data-site="'+site+'"]'))return;
        const module=document.createElement('script');
        module.type='module';module.src=proxied?'https://t.watchdog.io/replay.js':url.origin+'/replay.js';module.dataset.site=site;
        if(tag.nonce)module.nonce=tag.nonce;
        document.head.append(module);
      }
    }).catch(()=>{});
  }
  function track(name,props={},urgent=true){
    const p=new URLSearchParams(location.search);
    if(name!=="pageview"&&!queue.length)sample();
    queue.push({name,path:location.pathname+(tag.hasAttribute("data-hash")?location.hash:""),ref,source:p.get("utm_source"),medium:p.get("utm_medium"),campaign:p.get("utm_campaign"),props,
      ...(name==="pageview"?{view_id,search_query,utm_term}:{})});
    if(urgent||queue.length>=10||JSON.stringify(queue).length>12000)flush();
    else if(!timer)timer=setTimeout(flush,1200);
  }
  function view(){
    const path=location.pathname+(tag.hasAttribute("data-hash")?location.hash:"");
    if(last===path)return;
    if(queue.length)flush();
    sample();
    clearTimeout(checkpoint);
    view_id=crypto.getRandomValues(new Uint32Array(1))[0]||1;
    visible=sent=0;start=null;resume();
    last=path;track("pageview");ref=location.origin;
    // The recorder reads the new view ID locally. Never put URLs or IDs on the event.
    if(window.__wdRecorder)window.dispatchEvent(new Event("watchdog:pageview"));
    search_query=utm_term=undefined;
  }
  for(const k of ["pushState","replaceState"]){
    const old=history[k];history[k]=function(...args){const res=old.apply(this,args);view();return res};
  }
  addEventListener("popstate",view);
  addEventListener("hashchange",view);
  document.addEventListener("visibilitychange",()=>document.hidden?pause():resume());
  addEventListener("pagehide",pause);
  addEventListener("pageshow",resume);
  // Optional stub for calls before the deferred script has initialized.
  const pending=window.watchdog?.q;
  function custom(name,props){
    if(typeof name!=="string"||!name.trim()||name==="pageview"||/[\x00-\x1f\x7f-\x9f]/.test(name)||new Blob([name]).size>80)return false;
    if(props!==undefined){
      if(!props||typeof props!=="object"||Array.isArray(props))return false;
      try{if(new Blob([JSON.stringify(props)]).size>2048)return false}catch{return false}
    }
    track(name,props);
    return true;
  }
  window.watchdog=Object.assign(track,{loaded:true,track:custom,viewId:()=>view_id,recordingDisabled:!!window.watchdog?.recordingDisabled});
  view();
  if(Array.isArray(pending))for(const args of pending)custom(...args);
})();
