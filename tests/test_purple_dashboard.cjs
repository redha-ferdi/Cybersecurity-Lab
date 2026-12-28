// Author: Redha Ferdi | Brand: pinkred
const fs=require('fs'),vm=require('vm'),assert=require('assert'),path=require('path');
const html=fs.readFileSync(process.argv[2] || path.join(__dirname,'..','08-pinkred-SOC-Dashboard','dashboard.html'),'utf8');
const rows=[...html.matchAll(/<tr data-state="([^"]*)" data-mode="([^"]*)">([\s\S]*?)<\/tr>/g)].map(m=>({dataset:{state:m[1],mode:m[2]},textContent:m[3].replace(/<[^>]+>/g,''),hidden:false}));
const control=()=>({value:'',addEventListener(_,f){this.fn=f}});
const els={state:control(),mode:control(),query:control(),count:{textContent:''}};
const document={getElementById:id=>els[id],querySelectorAll:s=>{assert.equal(s,'tbody tr');return rows}};
vm.runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1],{document});
const visible=()=>rows.filter(r=>!r.hidden).length;
assert.equal(visible(),12);
els.mode.value='loopback_pre_post';els.mode.fn();assert.equal(visible(),5);
els.mode.value='synthetic_positive_negative';els.mode.fn();assert.equal(visible(),7);
els.mode.value='';els.query.value='PUR-011';els.query.fn();assert.equal(visible(),1);
els.query.value='';els.state.value='FAIL';els.state.fn();assert.equal(visible(),0);
els.state.value='PASS';els.state.fn();assert.equal(visible(),12);assert.equal(els.count.textContent,'12 résultat(s)');
console.log('Purple dashboard: 7 assertions passed, simulated DOM.');
