// desktopBootstrap installs only origin- and top-window-checked UI controls for the WebView2 shell; it must never expose backend mutation, credentials, or session APIs to page JavaScript.
package gui

import "encoding/json"

// desktopBootstrap only exposes window controls. No backend mutation/session API crosses this bridge.
func desktopBootstrap(origin string) string {
	encoded, _ := json.Marshal(origin)
	return `(function(){
 const origin=` + string(encoded) + `;
 if(location.origin!==origin || window.top!==window || window.__hufuDesktopReady)return;
 if(!window.chrome || !window.chrome.webview)return;
 const post=(name)=>window.chrome.webview.postMessage('hufu:window:'+name);
 window.bootPrefs=Object.freeze({web:false,desktopBridge:true});
 const external=(raw)=>{try{const u=new URL(raw,location.href);if(!['http:','https:'].includes(u.protocol)||u.username||u.password||u.origin===origin)return false;window.chrome.webview.postMessage('hufu:external:'+u.href);return true;}catch{return false;}};
 const enroll=(code)=>{if(typeof code!=='string'||!/^HU1-[0-9A-Z-]{8,}$/.test(code))return false;window.chrome.webview.postMessage('hufu:enroll:'+code);return true;};
 window.hufuDesktop=Object.freeze({minimise:()=>post('minimise'),minimize:()=>post('minimise'),toggleMaximise:()=>post('maximise'),close:()=>post('close'),openExternal:external,enroll:enroll});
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
