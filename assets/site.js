/* Keep native, keyboard-accessible navigation visible at desktop widths. */
(() => {
  const menu = document.querySelector('.site-menu');
  if (!menu) return;
  const desktop = window.matchMedia('(min-width: 1140px)');
  const toggle = menu.querySelector('summary');
  const adaptMenu = () => { menu.open = desktop.matches; };
  adaptMenu();
  desktop.addEventListener('change', adaptMenu);
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !desktop.matches && menu.open) {
      menu.open = false;
      toggle.focus();
    }
  });
  document.addEventListener('click', event => {
    if (!desktop.matches && menu.open && !menu.contains(event.target)) {
      menu.open = false;
    }
  });
  menu.querySelectorAll('a').forEach(link => {
    link.addEventListener('click', () => {
      if (!desktop.matches) menu.open = false;
    });
  });
})();


/* Evidence, Questioned — accessible command search across public pages and publications. */
(() => {
  const toolbar = document.querySelector('.site-header .topbar');
  if (!toolbar || !window.HTMLDialogElement) return;

  const launcher = document.createElement('button');
  launcher.type = 'button';
  launcher.className = 'site-search-trigger';
  launcher.setAttribute('aria-label', 'Search this website (Control or Command K)');
  launcher.setAttribute('aria-haspopup', 'dialog');
  launcher.innerHTML = '<span aria-hidden="true">⌕</span><span class="eq-search-text">Search</span><kbd aria-hidden="true">⌘ K</kbd>';
  const menu = toolbar.querySelector('.site-menu');
  toolbar.insertBefore(launcher, menu);

  const dialog = document.createElement('dialog');
  dialog.className = 'eq-search-dialog';
  dialog.setAttribute('aria-label', 'Search work, research and publications');
  dialog.innerHTML = '<div class="eq-search-head"><input type="search" aria-label="Search articles, projects and research" placeholder="Search research, tools, publications…" autocomplete="off"><button type="button" class="eq-search-close" aria-label="Close search">Esc</button></div><p class="eq-search-caption">EXPLORE THE SITE</p><ul class="eq-search-results" aria-live="polite"></ul><div class="eq-search-footer">↑ ↓ to navigate · Enter to open · Esc to close</div>';
  document.body.append(dialog);
  const input = dialog.querySelector('input');
  const results = dialog.querySelector('.eq-search-results');
  const closeButton = dialog.querySelector('.eq-search-close');
  const entries = [
    {title:'About — professional profile',label:'PROFILE',href:'/about/',keywords:'experience education biography'},
    {title:'Research — AI robustness in digital forensics',label:'RESEARCH',href:'/research/',keywords:'thesis adversarial artificial intelligence robustness'},
    {title:'Publications & technical writing',label:'WRITING',href:'/publications/',keywords:'red hot cyber digital forensics articles'},
    {title:'Projects — selected technical work',label:'PROJECTS',href:'/projects/',keywords:'portfolio security applied'},
    {title:'Evidence First — digital-evidence field guides',label:'METHODS',href:'/projects/evidence-first/',keywords:'first response preserve acquisition'},
    {title:'OSINT Threat Radar',label:'TOOL',href:'/tools/osint-threat-radar/',keywords:'intelligence threats monitoring'},
    {title:'Domain Risk Scan',label:'TOOL',href:'/tools/domain-risk-scan/',keywords:'domain dns email tls risk'},
    {title:'OpenGovSec',label:'TOOL',href:'/opengovsec/',keywords:'public sector security'},
    {title:'MSc thesis — AI robustness research',label:'RESEARCH',href:'/research/msc-thesis/',keywords:'dataset evaluation methodology results limitations reproducibility'},
    {title:'Digital Forensics — reading guide',label:'WRITING',href:'/publications/digital-forensics/',keywords:'series acquisition validation authenticity'},
    {title:'Digital Forensics — percorso di lettura',label:'ITALIANO',href:'/it/digital-forensics/',keywords:'rubrica prove digitali acquisizione autenticità'},
    {title:'Media & editorial information',label:'MEDIA',href:'/media/',keywords:'biography speaking editor'},
    {title:'Contact',label:'CONTACT',href:'/contact/',keywords:'email get in touch'},
    {title:'What disappears when a computer is switched off?',label:'QUESTION',href:'/#question-volatile',keywords:'volatile ram bitlocker live forensics'},
    {title:'Can AI miss evidence without warning?',label:'QUESTION',href:'/#question-ai',keywords:'false negatives model classification'},
    {title:'What does a negative forensic result prove?',label:'QUESTION',href:'/#question-negative',keywords:'forensic tool validation absence'},
    {title:'Are the files on the device or somewhere else?',label:'QUESTION',href:'/#question-cloud',keywords:'cloud acquisition remote'}
  ];
  let loaded = false;
  let previousFocus = null;
  const normalize = value => String(value || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  const search = () => {
    const terms = normalize(input.value).trim().split(/\s+/).filter(Boolean);
    const matches = entries.map((entry,i) => {
      const title = normalize(entry.title);
      const haystack = normalize(entry.title + ' ' + entry.label + ' ' + (entry.keywords || ''));
      if (!terms.every(term => haystack.includes(term))) return null;
      const score = terms.reduce((sum,term)=>sum+(title.includes(term)?3:1),0) + (entries.length-i)/1000;
      return {entry,score};
    }).filter(Boolean).sort((a,b)=>b.score-a.score).slice(0,10);
    results.replaceChildren();
    if (!matches.length) {
      const noResults = document.createElement('li');
      noResults.className = 'eq-no-results';
      noResults.textContent = 'No results. Try a broader term or browse Publications.';
      results.append(noResults);
      return;
    }
    for (const {entry} of matches) {
      const li = document.createElement('li');
      const a = document.createElement('a');
      a.href = entry.href;
      a.textContent = entry.title;
      if (entry.href.startsWith('https://')) {
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
      }
      const label = document.createElement('small');
      label.textContent = entry.label;
      a.append(label);
      li.append(a);
      results.append(li);
    }
  };
  async function loadArticles() {
    if (loaded) return;
    loaded = true;
    try {
      const response = await fetch('/data/publications.json', {cache:'default'});
      if (!response.ok) throw new Error('Publications unavailable');
      const data = await response.json();
      if (!data || !Array.isArray(data.articles)) return;
      for (const article of data.articles) {
        if (typeof article.title !== 'string' || typeof article.url !== 'string') continue;
        if (!/^https:\/\/www\.redhotcyber\.com\/post\//.test(article.url)) continue;
        entries.push({title:article.title,label:'ARTICLE',href:article.url,keywords:(article.tags || []).join(' ') + ' ' + (article.description || '')});
      }
      if (dialog.open) search();
    } catch (error) {
      loaded = false; /* Retry on next search. */
    }
  }
  function openSearch() {
    if (dialog.open) return;
    previousFocus = document.activeElement;
    dialog.showModal();
    input.value = '';
    input.focus();
    search();
    void loadArticles();
  }
  function closeSearch() {
    dialog.close();
  }
  launcher.addEventListener('click', openSearch);
  document.querySelectorAll('[data-open-search]').forEach(button => button.addEventListener('click',openSearch));
  closeButton.addEventListener('click',closeSearch);
  dialog.addEventListener('click', event => { if (event.target === dialog) closeSearch(); });
  dialog.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      closeSearch();
    }
  }, true);
  dialog.addEventListener('close', () => { if (previousFocus && previousFocus.isConnected) previousFocus.focus(); });
  input.addEventListener('input',search);
  input.addEventListener('keydown', event => {
    if (event.key === 'ArrowDown') {
      const first = results.querySelector('a');
      if (first) {event.preventDefault();first.focus();}
    }
    if (event.key === 'Enter') {
      const first = results.querySelector('a');
      if (first) {event.preventDefault();first.click();}
    }
  });
  results.addEventListener('keydown', event => {
    const anchors = [...results.querySelectorAll('a')];
    const current = anchors.indexOf(document.activeElement);
    if (event.key === 'ArrowDown' && current < anchors.length-1) {
      event.preventDefault();anchors[current+1].focus();
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (current <= 0) input.focus();
      else anchors[current-1].focus();
    }
  });
  document.addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      openSearch();
    }
  });
})();

/* Keep filters functional and native on the homepage. */
(() => {
  const filters = document.querySelectorAll('.eq-home [data-filter]');
  const articles = document.querySelectorAll('.eq-home .article-list [data-topic]');
  const status = document.getElementById('filter-count');
  if (!filters.length || !status) return;
  filters.forEach(button => button.addEventListener('click', () => {
    const value = button.getAttribute('data-filter');
    let count = 0;
    filters.forEach(filter => {
      const active = filter === button;
      filter.classList.toggle('active',active);
      filter.setAttribute('aria-pressed',String(active));
    });
    articles.forEach(article => {
      const visible = value === 'all' || value === article.dataset.topic;
      article.hidden = !visible;
      if (visible) count++;
    });
    status.textContent = 'Showing ' + count + ' selected article' + (count === 1 ? '' : 's');
  }));
})();

/* Publication categories. */
(() => {const filters=[...document.querySelectorAll('[data-topic-filter]')];const cards=[...document.querySelectorAll('[data-article-topic]')];const status=document.getElementById('publication-filter-count');if(!filters.length)return;for(const button of filters){button.addEventListener('click',()=>{let count=0;for(const b of filters)b.setAttribute('aria-pressed',String(b===button));for(const card of cards){card.hidden=button.dataset.topicFilter!=='all'&&card.dataset.articleTopic!==button.dataset.topicFilter;if(!card.hidden)count++;}if(status)status.textContent='Showing '+count+' article'+(count===1?'':'s');});}})();
