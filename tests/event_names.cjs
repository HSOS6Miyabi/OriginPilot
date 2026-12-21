// Local regression for the actual UI mapping; no network, DOM or database.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const source=readFileSync(path.join(__dirname,'..','web','app.js'),'utf8');
const grab=prefix=>{
  const lines=source.split(/\r?\n/).filter(line=>line.startsWith(prefix));
  assert.equal(lines.length,1,`expected exactly one ${prefix}`);
  return lines[0];
};
const mapping=vm.runInNewContext([
  grab('const esc='),grab('const eventNames='),grab('const eventName='),
  grab('const options='),'({eventNames,eventName,options})'
].join('\n'));
const allKinds=['all_down','cloud_error','cloud_observed','ddns_confirmed','ddns_error',
'ddns_requested','ddns_timeout','origin_down','origin_suppressed','origin_unknown','origin_up',
'public_down','public_up','switch_accepted','switch_confirmed','switch_deferred','switch_error',
'switch_requested','switch_simulated','switch_timeout'];
test('all 20 supported historical event types have labels and history filter options',()=>{
  assert.deepEqual(Object.keys(mapping.eventNames).sort(),allKinds);
  const html=mapping.options({'':'全部类型',...mapping.eventNames},'');
  for(const k of allKinds){
    assert.equal(mapping.eventName(k),mapping.eventNames[k]);
    assert.ok(html.includes(`value="${k}"`));
  }
  assert.equal(mapping.eventName('switch_deferred'),'切换延后');
  assert.equal((html.match(/<option /g)||[]).length,21);
  assert.ok(source.includes("options({'':'全部类型',...eventNames},'')"));
});
test('unknown historical kinds stay exactly as recorded instead of inherited properties',()=>{
  for(const k of ['historic_2019','constructor','toString','__proto__','hasOwnProperty','旧版事件','']){
    assert.equal(mapping.eventName(k),k);
  }
});
test('table and CSV both use the same event name conversion',()=>{
  assert.match(source,/eventName\(r\.kind\),r\.message/);
  assert.match(source,/esc\(eventName\(e\.kind\)\)/);
  assert.doesNotMatch(source,/eventNames\[[re]\.kind\]\|\|[re]\.kind/);
});
