'use strict';
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const fixture=JSON.parse(fs.readFileSync(0,'utf8'));
const source=fs.readFileSync('static/app.js','utf8');
const end=source.lastIndexOf('(async()=>{try{token=');assert(end>0);
const nodes=new Map();const document={querySelector(s){if(!nodes.has(s))nodes.set(s,{innerHTML:'',textContent:''});return nodes.get(s);},querySelectorAll(){return []},addEventListener(){}};
const ctx=vm.createContext({document,console,fixture});vm.runInContext(source.slice(0,end),ctx);
vm.runInContext(`state=fixture.state; labData=fixture.lab; benchmarkData=fixture.benchmark; selected='r'; fittedData=fixture.fitted; sessionInfo={username:'admin',role:'admin',workspace:'default'};`,ctx);
const pages=['overview','registry','evaluation','security','lab','governance','reports','activity','analytics','benchmark','incidents','model','intelligence','account'];
for(const p of pages){const html=vm.runInContext(`page=${JSON.stringify(p)};render();view.innerHTML`,ctx);assert(html.includes('<h1>'),p);assert(!html.includes('Demo <unsafe>'),p);assert(!html.includes('undefined'),p);}
for(const k of ['batch','fairness','drift']){const html=vm.runInContext(`selectedAnalytics=${JSON.stringify(k)};analyticsPage()`,ctx);assert(html.includes('Analysis results'));assert(html.includes('Model version: 1'));}
assert(vm.runInContext('controls(fixture.controls)',ctx).includes('Human verification required'));
console.log('PASS: 14 page templates, 3 analytics result templates, source references and HTML escaping (Node VM; no browser).');
