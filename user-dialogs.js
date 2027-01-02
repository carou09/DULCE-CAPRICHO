document.querySelectorAll('[data-manage-user]').forEach(trigger=>{
  const dialog=trigger.nextElementSibling;
  const options=dialog.querySelector('[data-user-options]');
  const back=dialog.querySelector('[data-user-back]');
  const panels=[...dialog.querySelectorAll('[data-user-panel]')];
  const dirty=()=>panels.some(panel=>Array.from(panel.querySelector('form').elements).some(input=>input.matches('input:not([type=hidden]),select')&&(input.tagName==='SELECT'?input.selectedIndex!==Array.from(input.options).findIndex(option=>option.defaultSelected||option.index===0):input.value!==input.defaultValue)));
  const mayDiscard=()=>!dirty()||confirm('Tienes cambios sin guardar. ¿Quieres descartarlos?');
  function reset(){
    panels.forEach(panel=>{panel.hidden=true;panel.querySelector('form').reset();panel.querySelectorAll('input[minlength]').forEach(checkPortalPassword);});
    back.hidden=true;
    options.hidden=false;
  }
  trigger.addEventListener('click',()=>{reset();dialog.showModal();options.querySelector('button').focus();});
  options.addEventListener('click',event=>{
    const button=event.target.closest('[data-user-action]');
    if(!button)return;
    const panel=panels.find(item=>item.dataset.userPanel===button.dataset.userAction);
    panel.querySelector('.user-action-heading').append(back);
    options.hidden=true;back.hidden=false;panel.hidden=false;
    panel.querySelector('input:not([type=hidden]),select')?.focus();
  });
  back.addEventListener('click',()=>{if(mayDiscard()){reset();options.querySelector('button').focus();}});
  dialog.querySelector('[data-close-user]').addEventListener('click',()=>{if(mayDiscard())dialog.close();});
  dialog.addEventListener('cancel',event=>{if(!mayDiscard())event.preventDefault();});
  dialog.addEventListener('close',()=>{reset();trigger.focus();});
});
