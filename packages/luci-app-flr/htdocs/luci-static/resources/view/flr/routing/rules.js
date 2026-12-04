'use strict';
'require view';
'require flr';

// Routing · custom rules: hand-picked domains and IPv4 addresses, subnets or
// ranges sent through the VPN or directly through the ISP. Every edit names
// the list revision it was made against; a changed list is reloaded.
async function readRules(profile,args){
 args.profile=profile;
 var list=await flr.routing('routing-rules',args);
 if(!list || !Array.isArray(list.rules) || (profile && list.profile!==profile))throw new Error(_('FLR returned no valid reply. Check the service and retry.'));
 return list;
}
function renderRules(policy,list) {
  var profile=policy.profile,live=policy.live || {},activeMode=live.applied_mode || policy.mode;
  var state={list:list,query:'',offset:0,limit:50},canWrite=L.hasViewPermission();
  function field(tag,attrs,children){attrs=attrs || {};attrs.disabled=canWrite?null:true;return E(tag,attrs,children);}
  var types=[['',_('Detect automatically')],['domain',_('Domain and subdomains')],['ip',_('IPv4 address')],['cidr',_('IPv4 subnet (CIDR)')],['range',_('IPv4 range (first-last)')]];
  var modes=[['vpn',_('Through the VPN')],['direct',_('Directly through the ISP')]];
  var typeNames={domain:_('domain'),ip:_('address'),cidr:_('subnet'),range:_('range')};
  var listBox=E('div',{class:'flr-rules'}),info=E('p',{class:'flr-muted'});
  async function refresh(){state.list=await readRules(profile,{query:state.query,offset:state.offset,limit:state.limit});draw();}
  async function after(result){
   if(!profile && policy.mode==='direct')flr.notify(_('Rules saved. Direct mode bypasses them.'));
   else if(result && result.apply)flr.notify(flr.applyText(result.apply));
   await refresh();
  }
  async function failed(error){if(/routing rules changed/i.test(error && error.message || ''))await refresh();}
  function act(label,make,aria){return flr.action(label,function(){var request=make();request.routing.profile=profile;request.routing.revision=state.list.revision;return request;},after,failed,aria);}
  function select(options,value,name){return field('select',{'data-field':name},options.map(function(o){return E('option',{value:o[0],selected:o[0]===value?true:null},[o[1]]);}));}
  // One rule form; read() checks the obvious mistakes before the router does.
  function form(rule,prefix) {
   rule=rule || {type:'',value:'',mode:'vpn',comment:'',enabled:true};
   var value=field('input',{type:'text',maxlength:253,value:rule.value,'data-field':prefix+'value',placeholder:'example.com, 198.51.100.7, 198.51.100.0/24, 198.51.100.10-198.51.100.20'});
   var type=select(types,rule.type || '',prefix+'type'),mode=select(modes,rule.mode,prefix+'mode');
   var comment=field('input',{type:'text',maxlength:120,value:rule.comment || '','data-field':prefix+'comment'}),enabled=field('input',{type:'checkbox',checked:rule.enabled?true:null,'data-field':prefix+'enabled'});
   return {nodes:[flr.field(_('Domain or address'),value),flr.field(_('Type'),type),flr.field(_('Route'),mode),flr.field(_('Comment (optional)'),comment),flr.field(_('Rule enabled'),enabled)],
    value:value,comment:comment,
    read:function() {
     var v=String(value.value || '').trim();
     if(!v)throw new Error(_('Enter a domain, an IPv4 address, a subnet or a range.'));
     if(v.indexOf(':')>=0)throw new Error(_('Only IPv4 is supported: FLR does not route IPv6 destinations.'));
     if(!modes.some(function(m){return m[0]===mode.value;}) || !types.some(function(t){return t[0]===type.value;}))throw new Error(_('Choose a type and a route.'));
     return {type:type.value,value:v,mode:mode.value,comment:String(comment.value || '').trim(),enabled:!!enabled.checked};
    }};
  }
  var add=form(null,'new-');
  var addCard=E('section',{class:'flr-card'},[E('h3',{},_('Add a rule'))].concat(add.nodes,[act(_('Add rule'),function(){return {operation:'routing-rule-add',routing:{rule:add.read()}};})]));
  function ruleCard(rule) {
   var edit=form(rule,'edit-'+rule.id+'-'),badges=[E('span',{class:'flr-badge'},[rule.mode==='vpn'?_('via VPN'):_('direct (ISP)')]),E('span',{class:'flr-badge'},[typeNames[rule.type] || String(rule.type)])];
   if(!rule.enabled)badges.push(E('span',{class:'flr-badge'},_('rule disabled')));
   var notes=[];
   if(rule.local)notes.push(E('p',{class:'flr-notice'},_('Local destinations cover this rule; there they always stay local.')));
   if(rule.mode==='direct' && ((activeMode==='full' && profile!=='tunnel') || (!profile && activeMode==='tunnel')))
    notes.push(E('p',{class:'flr-muted'},_('Direct rules are inactive in this mode.')));
   function update(changes){var r={type:rule.type,value:rule.value,mode:rule.mode,comment:rule.comment || '',enabled:rule.enabled};Object.keys(changes).forEach(function(k){r[k]=changes[k];});return {operation:'routing-rule-update',routing:{id:rule.id,rule:r}};}
   return E('article',{class:'flr-card flr-rule','data-rule':rule.id},[
    E('div',{class:'flr-connection-head'},[E('h4',{class:'flr-value'},[String(rule.value)])].concat(badges)),
    rule.comment?E('p',{class:'flr-muted'},[String(rule.comment)]):'',
   ].concat(notes,[
    E('div',{class:'flr-actions'},[
     act(rule.enabled?_('Disable'):_('Enable'),function(){return update({enabled:!rule.enabled});},(rule.enabled?_('Disable rule %s'):_('Enable rule %s')).format(rule.value)),
     act(_('Delete'),function(){if(!window.confirm(_('Delete the rule for "%s"?').format(rule.value)))throw new Error(_('Deletion cancelled.'));return {operation:'routing-rule-delete',routing:{id:rule.id}};},_('Delete rule %s').format(rule.value))]),
    E('details',{class:'flr-details'},[E('summary',{},_('Edit'))].concat(edit.nodes,[act(_('Save rule'),function(){return {operation:'routing-rule-update',routing:{id:rule.id,rule:edit.read()}};},_('Save rule %s').format(rule.value))]))]).filter(Boolean));
  }
  var search=E('input',{type:'search',maxlength:200,placeholder:_('Search rules and comments'),'data-field':'rule-query'});
  var prev=E('button',{class:'cbi-button',click:function(){state.offset=Math.max(0,state.offset-state.limit);return refresh().catch(flr.error);}},_('Previous page'));
  var next=E('button',{class:'cbi-button',click:function(){state.offset+=state.limit;return refresh().catch(flr.error);}},_('Next page'));
  function draw() {
   var l=state.list,rules=l.rules || [],from=rules.length?l.offset+1:0,to=l.offset+rules.length;
   listBox.replaceChildren.apply(listBox,rules.length?rules.map(ruleCard):[E('p',{class:'flr-muted'},_('No custom rules match.'))]);
   info.replaceChildren(_('Rules %s–%s of %s matching (%s in total).').format(from,to,l.matched,l.total));
   prev.disabled=l.offset>0?null:true;next.disabled=to<l.matched?null:true;
   if(l.error)info.replaceChildren(_('Rules %s–%s of %s matching (%s in total).').format(from,to,l.matched,l.total),E('br'),_('The stored rules file is not in use: %s').format(l.error));
  }
  draw();
  return [
   E('section',{class:'flr-card'},[
    activeMode==='direct'?E('p',{class:'flr-notice'},_('Direct mode bypasses custom rules. You can edit saved rules for the other modes.')):flr.routingProfileStatus(policy),
    E('p',{},_('A custom rule matches a domain and its subdomains, an IPv4 address, subnet or range. The most specific active rule wins. When two active rules match the same destination equally, the VPN rule wins. Local destinations stay on the LAN.')),
    E('p',{class:'flr-muted'},profile?_('Full proxy and Tunnel each have VPN and direct rules. Changes to active rules apply to new connections.'):_('Full proxy applies both VPN and direct rules. Tunnel applies VPN rules. Changes to active rules apply to new connections. Rules are stored on the router.'))]),
   addCard,
   E('section',{class:'flr-card'},[E('h3',{},_('Rules')),E('div',{class:'flr-actions'},[search,E('button',{class:'cbi-button',click:function(){state.query=search.value;state.offset=0;return refresh().catch(flr.error);}},_('Search'))]),info,listBox,E('div',{class:'flr-actions'},[prev,next])])];
}
return view.extend({
 load:async function(){
  try {
   var preferred=new URLSearchParams(window.location.search).get('profile');
   var policy=await flr.initialRoutingPolicy(preferred);
   return {policy:policy,list:await readRules(policy.profile,{offset:0,limit:50})};
  } catch(e) {return {unsupported:String(e && e.message || e)};}
 },
 render:function(data){
  var head=[flr.style(),E('h2',{},_('Routing · custom rules'))];
  if(data.unsupported)return E('div',{class:'flr-page'},head.concat([E('p',{class:'flr-notice'},[_('The controller did not return the custom rules: %s').format(data.unsupported)])]));
  var body=E('div',{},renderRules(data.policy,data.list));
  var control=flr.routingProfileControl(data.policy.profile,body,async function(profile){
   var selected=await Promise.all([flr.routingPolicy(profile),readRules(profile,{offset:0,limit:50})]);
   body.replaceChildren.apply(body,renderRules(selected[0],selected[1]));
  });
  return E('div',{class:'flr-page'},head.concat([control,body].filter(Boolean)));
 },handleSave:null,handleSaveApply:null,handleReset:null
});
