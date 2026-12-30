import test from 'node:test';
import assert from 'node:assert/strict';
import { resourceOptions } from '../assets/resource-picker.js';
import { createAPI } from '../assets/api.js';

test('catalog displays exact resolved names only, never wildcard or duplicate entries',()=> {
  assert.deepEqual(resourceOptions({items:[{name:'owner/repo',label:'Repo',source:'upstream'},{name:'owner/repo'},{name:'@org/pkg'},{name:'@org/*'},{name:' owner/repo'},{name:'bad\nname'}]}),[{name:'owner/repo',label:'Repo'},{name:'@org/pkg',label:'@org/pkg'}]);
  assert.deepEqual(resourceOptions({items:null}),[]);
  assert.deepEqual(resourceOptions({items:[{name:'team/image',source:'declared'}]}),[{name:'team/image',label:'team/image',declared:true}]);
  assert.deepEqual(resourceOptions({items:[{name:'@org/pkg',source:'existing'}]}),[{name:'@org/pkg',label:'@org/pkg',previous:true}]);
});

test('resource search is encoded as data, with no path/scheme interpretation',async()=> {
  let url;
  const client=createAPI(async(path)=>{url=new URL(path,'https://manager.invalid');return new Response('{"items":[]}',{headers:{'content-type':'application/json'}})});
  const q='团队/名字 .. ?#& https://elsewhere.invalid';
  await client.request('/providers/p1/resources',{query:{q}});
  assert.equal(url.pathname,'/api/v1/providers/p1/resources');
  assert.equal(url.searchParams.get('q'),q);
  assert.equal(url.origin,'https://manager.invalid');
});
