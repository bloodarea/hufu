// Recovery after external job cancellation. Only this runner's exact temp root is eligible.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {spawnSync} from 'node:child_process';
const target=fs.realpathSync.native(process.argv[2]);
if(path.dirname(target).toLowerCase()!==fs.realpathSync.native(os.tmpdir()).toLowerCase()||!/^hufu-m3-04-[A-Za-z0-9]+$/.test(path.basename(target)))throw Error('not an exact E2E temporary root');
const ports=process.argv.slice(4).map(Number);
const escaped=target.replaceAll("'","''");
const p=spawnSync('powershell.exe',['-NoProfile','-Command',`$p=@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith('${escaped}\\',[System.StringComparison]::OrdinalIgnoreCase) }); $p | Select-Object ProcessId,Name | ConvertTo-Json -Compress; if($p.Count -gt 0){exit 4}`],{encoding:'utf8'});
if(p.status!==0)throw Error('owned processes still running: '+p.stdout+p.stderr);
const checked=await Promise.all(ports.map(port=>new Promise(resolve=>{const s=net.connect({host:'127.0.0.1',port});s.once('connect',()=>{s.destroy();resolve({port,closed:false})});s.once('error',()=>resolve({port,closed:true}));s.setTimeout(500,()=>{s.destroy();resolve({port,closed:true})})})));
if(checked.some(p=>!p.closed))throw Error('test port still listening');
fs.rmSync(target,{recursive:true,force:true,maxRetries:5,retryDelay:250});
const receipt={reason:'external job cancellation after unbounded fixture request',processes_exited:true,query:'Win32_Process ExecutablePath starts with exact owned temporary directory',ports:checked,temporary_directory_deleted:!fs.existsSync(target)};
fs.writeFileSync(process.argv[3],JSON.stringify(receipt,null,2)+'\n');
console.log(JSON.stringify(receipt));
