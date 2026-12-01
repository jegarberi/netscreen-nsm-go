// Pages are swapped into <body> by htmx (hx-boost) instead of being loaded, so
// timers and document listeners outlive the page that made them unless they are
// tied to it. Page scripts use these helpers.
(function(){
  var ctl = new AbortController(), pending = 0;
  window.page = {
    // Called first thing in every page body: ends the previous page.
    start: function(){ ctl.abort(); ctl = new AbortController(); pending = 0; },
    // Aborts when the page is replaced; pass to addEventListener and fetch.
    signal: function(){ return ctl.signal; },
    every: function(fn, ms){
      var id = setInterval(fn, ms);
      ctl.signal.addEventListener('abort', function(){ clearInterval(id); });
      return id;
    },
    // innerHTML whose links and forms are boosted too.
    html: function(el, html){ el.innerHTML = html; if (window.htmx) htmx.process(el); },
    // Reload the current page in place. Waits for a request the user started.
    refresh: function(){
      if (!window.htmx) { location.reload(); return; }
      var sig = ctl.signal;
      if (pending > 0) { setTimeout(function(){ if (!sig.aborted) page.refresh(); }, 300); return; }
      htmx.ajax('GET', location.pathname + location.search, {target: document.body, swap: 'innerHTML'});
    }
  };
  document.addEventListener('htmx:beforeSend', function(){ pending++; });
  document.addEventListener('htmx:afterRequest', function(){ pending = Math.max(0, pending - 1); });
  // Back/Forward must not be overwritten by a response still on its way.
  window.addEventListener('popstate', function(){ if (window.htmx) htmx.trigger(document.body, 'htmx:abort'); });
  document.addEventListener('htmx:sendError', function(){
    var el = document.getElementById('net-error');
    if (el) el.classList.remove('hidden');
  });
  document.addEventListener('htmx:afterOnLoad', function(){
    var el = document.getElementById('net-error');
    if (el) el.classList.add('hidden');
  });
})();
