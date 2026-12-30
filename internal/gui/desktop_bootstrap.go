// desktopBootstrap installs only origin- and top-window-checked UI controls for the WebView2 shell; it may supply only a native, one-use session bootstrap grant; ordinary privileged APIs remain unavailable through the bridge.
package gui

import "encoding/json"

// desktopBootstrap only exposes window controls. Only a one-use native session bootstrap, when explicitly minted, crosses this bridge.
func desktopBootstrap(origin string, capability ...string) string {
	encoded, _ := json.Marshal(origin)
	// The one exception to the UI-only bridge is a narrowly scoped one-use
	// bootstrap. No token is exposed as a property, URL, storage, or log.
	auth, authMethod := "", ""
	if len(capability) == 1 && capability[0] != "" {
		grant, _ := json.Marshal(capability[0])
		auth = `let grant=` + string(grant) + `;
 const authenticate=async()=>{
   if(!grant)return false;
   const value=grant;grant='';
   const csrf=await fetch('/api/v1/auth/csrf',{credentials:'same-origin',redirect:'error'});
   if(!csrf.ok)return false;
   const token=document.cookie.split('; ').find(v=>v.startsWith('__Host-hufu_admin_csrf='))?.split('=')[1];
   if(!token)return false;
   const response=await fetch('/api/v1/auth/desktop-session',{method:'POST',credentials:'same-origin',redirect:'error',headers:{'Content-Type':'application/json','X-CSRF-Token':token},body:JSON.stringify({capability:value})});
   return response.ok;
 };
`
		authMethod = ",authenticate:authenticate"
	}
	return `(function(){
 const origin=` + string(encoded) + `;
 if(location.origin!==origin || window.top!==window || window.__hufuDesktopReady)return;
 if(!window.chrome || !window.chrome.webview)return;
 const post=(name)=>window.chrome.webview.postMessage('hufu:window:'+name);
 window.bootPrefs=Object.freeze({web:false,desktopBridge:true});
 const external=(raw)=>{try{const u=new URL(raw,location.href);if(!['http:','https:'].includes(u.protocol)||u.username||u.password||u.origin===origin)return false;window.chrome.webview.postMessage('hufu:external:'+u.href);return true;}catch{return false;}};
 const enroll=(code)=>{if(typeof code!=='string'||!/^HU1-[0-9A-Z-]{8,}$/.test(code))return false;window.chrome.webview.postMessage('hufu:enroll:'+code);return true;};
 ` + auth + `
 window.hufuDesktop=Object.freeze({minimise:()=>post('minimise'),minimize:()=>post('minimise'),toggleMaximise:()=>post('maximise'),close:()=>post('close'),openExternal:external,enroll:enroll` + authMethod + `});
 // Best-effort external-link routing; Wails does not expose cancellable navigation.
 document.addEventListener('click',event=>{const a=event.target.closest&&event.target.closest('a[href]');if(a&&external(a.href)){event.preventDefault();event.stopImmediatePropagation();}},true);
 const nativeOpen=window.open.bind(window);
 window.open=(raw,...args)=>external(raw)?null:nativeOpen(raw,...args);
 const classes=()=>{document.documentElement.classList.add('win');if(document.body){document.body.classList.remove('web');document.body.classList.add('window');}};
 classes();
 document.addEventListener('click',event=>{
  const button=event.target.closest && event.target.closest('[data-window-action]');
  if(!button)return;
  const command={minimise:'minimise',minimize:'minimise',maximise:'maximise',maximize:'maximise',close:'close'}[button.dataset.windowAction];
  if(command){event.preventDefault();post(command);}
 });
 document.addEventListener('mousedown',event=>{
  if(event.button!==0 || event.detail>1)return;
  if(event.target.closest('button,input,select,textarea,a,[data-window-action]'))return;
  if(getComputedStyle(event.target).getPropertyValue('--wails-draggable').trim()==='drag')post('drag');
 });
 document.addEventListener('dblclick',event=>{
  if(event.button===0 && !event.target.closest('button,input,a') && getComputedStyle(event.target).getPropertyValue('--wails-draggable').trim()==='drag')post('maximise');
 });
 window.__hufuDesktopReady=true;
 window.dispatchEvent(new CustomEvent('hufu:desktop-ready',{detail:window.bootPrefs}));
})();`
}
