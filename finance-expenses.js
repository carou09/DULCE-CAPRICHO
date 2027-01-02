(() => {
  const normalize = value => value.normalize('NFD').replace(/\p{M}/gu,'').toLowerCase().trim();
  const currency = new Intl.NumberFormat('es-MX',{style:'currency',currency:'MXN'});
  for (const dialog of document.querySelectorAll('[data-expense-manager]')) {
    const form=dialog.querySelector('form');
    const search=form.querySelector('[data-search]'), date=form.querySelector('[data-date]');
    const prompt=form.querySelector('[data-editor-prompt]');
    const results=form.querySelector('[data-results]');
    const entries=[...form.querySelectorAll('[data-select-expense]')].map(button=>{
      const id=button.dataset.selectExpense;
      return {button,editor:document.getElementById(button.getAttribute('aria-controls')),
        concept:form.elements['concept_'+id],amount:form.elements['amount_'+id],
        end:form.elements['end_'+id],remove:form.elements['delete_'+id]};
    });
    let selected=null,timer;
    const money=value=>currency.format(value)+' MXN';
    const changed=item=>item.remove.checked||[item.concept,item.amount,item.end].some(input=>input&&input.value!==input.defaultValue);
    const select=item=>{
      selected=item;
      for(const entry of entries){
        entry.editor.hidden=entry!==item;
        entry.button.setAttribute('aria-pressed',String(entry===item));
      }
      if(prompt)prompt.hidden=Boolean(item);
    };
    const dates=day=>{
      const [year,month,number]=day.split('-');
      return [day,[number,month,year].join('/'),[number,month,year].join('-'),day&&new Date(day+'T12:00:00').toLocaleDateString('es-MX',{day:'numeric',month:'long',year:'numeric'})].join(' ');
    };
    const refresh=()=>{
      const terms=normalize(search.value).split(/\s+/).filter(Boolean);
      let count=0,total=0;
      for(const item of entries){
        const {button,concept,amount,remove}=item;
        const haystack=normalize([concept.value,concept.defaultValue,button.dataset.context,dates(button.dataset.day)].join(' '));
        const visible=terms.every(term=>haystack.includes(term))&&(!date.value||date.value===button.dataset.day);
        button.hidden=!visible;
        button.querySelector('[data-option-concept]').textContent=concept.value;
        button.querySelector('[data-option-amount]').textContent=money(Number(amount.value)||0);
        button.querySelector('[data-draft-label]').textContent=remove.checked?'Se eliminará al guardar':changed(item)?'Editado':'';
        if(visible){count++;total+=Number(button.dataset.total);}
      }
      if(selected?.button.hidden)select(null);
      if(terms.length||date.value) results.textContent=count+' '+(count===1?'gasto encontrado':'gastos encontrados')+' · Total visible: '+money(total)+' (registrado)';
      else results.textContent=count+' '+(count===1?'gasto':'gastos');
      const empty=form.querySelector('[data-empty]');
      if(empty)empty.hidden=count>0;
    };
    entries.forEach(item=>{
      item.button.addEventListener('click',()=>select(item));
      item.editor.addEventListener('input',refresh);
    });
    search.addEventListener('input',()=>{clearTimeout(timer);timer=setTimeout(refresh,200);});
    date.addEventListener('input',refresh);
    const clear=()=>{clearTimeout(timer);search.value='';date.value='';refresh();};
    form.querySelectorAll('[data-clear]').forEach(button=>button.addEventListener('click',()=>{clear();search.focus();}));
    dialog.addEventListener('close',()=>{form.reset();select(null);clear();});
    form.addEventListener('submit',event=>{
      for(const item of entries){
        if(item.remove.checked)continue;
        item.concept.setCustomValidity(item.concept.value.trim()?'':'Escribe el concepto.');
        const invalid=[item.concept,item.amount,item.end].find(input=>input&&!input.validity.valid);
        if(invalid){event.preventDefault();clear();select(item);invalid.reportValidity();return;}
      }
      for(const item of entries){
        if(changed(item))continue;
        for(const input of item.editor.querySelectorAll('input'))input.disabled=true;
      }
    });
    form.addEventListener('input',event=>{if(event.target.name.startsWith('concept_'))event.target.setCustomValidity('');});
    refresh();
  }
  for(const card of document.querySelectorAll('.finance-order')){
    card.querySelector('summary').setAttribute('aria-controls',card.querySelector('.finance-order-body').id='finance-order-'+[...document.querySelectorAll('.finance-order')].indexOf(card));
    const summary=card.querySelector('summary');
    summary.setAttribute('aria-expanded','false');
    card.addEventListener('toggle',()=>summary.setAttribute('aria-expanded',String(card.open)));
  }
})();
