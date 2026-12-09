/* MTA-STS live check — runs entirely in the browser via DNS-over-HTTPS. */
(function () {
  'use strict';

  var form = document.getElementById('checker');
  var input = document.getElementById('domain');
  var button = document.getElementById('check-btn');
  var result = document.getElementById('result');

  var ENDPOINTS = [
    function (name, type) {
      return 'https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(name) + '&type=' + type;
    },
    function (name, type) {
      return 'https://dns.google/resolve?name=' + encodeURIComponent(name) + '&type=' + type;
    }
  ];

  var TYPE_CODES = { TXT: 16, MX: 15 };

  function timeout(ms) {
    if (window.AbortSignal && AbortSignal.timeout) return AbortSignal.timeout(ms);
    var ctrl = new AbortController();
    setTimeout(function () { ctrl.abort(); }, ms);
    return ctrl.signal;
  }

  async function dnsQuery(name, type) {
    var lastError = null;
    for (var i = 0; i < ENDPOINTS.length; i++) {
      try {
        var res = await fetch(ENDPOINTS[i](name, type), {
          headers: { accept: 'application/dns-json' },
          signal: timeout(7000)
        });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        var json = await res.json();
        var answers = (json.Answer || []).filter(function (a) {
          return !a.type || a.type === TYPE_CODES[type];
        });
        return { ok: true, answers: answers, status: json.Status };
      } catch (err) {
        lastError = err;
      }
    }
    return { ok: false, answers: [], error: lastError ? lastError.message : 'unbekannt' };
  }

  function txtValue(data) {
    var parts = data.match(/"((?:[^"\\]|\\.)*)"/g);
    if (parts && parts.length) {
      return parts.map(function (p) { return p.slice(1, -1); }).join('');
    }
    return data.trim();
  }

  function mxValue(data) {
    var m = data.trim().match(/^(\d+)\s+(\S+?)\.?$/);
    if (!m) return { prio: '', host: data.trim().replace(/\.$/, '') };
    return { prio: m[1], host: m[2].replace(/\.$/, '') };
  }

  function parsePolicy(text) {
    var out = { version: null, mode: null, mx: [], max_age: null };
    text.split(/\r?\n/).forEach(function (line) {
      var m = line.match(/^\s*([a-zA-Z_]+)\s*:\s*(.*?)\s*$/);
      if (!m) return;
      var key = m[1].toLowerCase();
      var val = m[2];
      if (key === 'version') out.version = val;
      else if (key === 'mode') out.mode = val.toLowerCase();
      else if (key === 'mx') out.mx.push(val.toLowerCase().replace(/\.$/, ''));
      else if (key === 'max_age') out.max_age = val;
    });
    return out;
  }

  async function fetchPolicy(domain) {
    try {
      var res = await fetch('https://mta-sts.' + domain + '/.well-known/mta-sts.txt', {
        signal: timeout(8000),
        cache: 'no-store'
      });
      if (!res.ok) return { ok: false, reason: 'http', status: res.status };
      var text = await res.text();
      if (!/version\s*:\s*STSv1/i.test(text)) return { ok: false, reason: 'invalid' };
      return { ok: true, text: text.trim(), policy: parsePolicy(text) };
    } catch (err) {
      if (err && err.name === 'AbortError') return { ok: false, reason: 'timeout' };
      // Browsers report a blocked cross-origin read as a TypeError.
      return { ok: false, reason: 'cors' };
    }
  }

  function matches(pattern, host) {
    if (pattern === host) return true;
    if (pattern.indexOf('*.') === 0) {
      var suffix = pattern.slice(1);
      return host.length > suffix.length && host.slice(-suffix.length) === suffix;
    }
    return false;
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  }

  function chip(label, kind) {
    return el('span', 'chip chip-' + kind, label);
  }

  function recordCard(label, statusChip, body, detail) {
    var card = el('div', 'record');
    var top = el('div', 'record-top');
    top.appendChild(el('span', 'mono-label', label));
    if (statusChip) top.appendChild(statusChip);
    card.appendChild(top);
    if (body) card.appendChild(body);
    if (detail) card.appendChild(detail);
    return card;
  }

  function pre(text, empty) {
    var node = el('pre', empty ? 'empty' : null, text);
    return node;
  }

  function link(href, text) {
    var a = document.createElement('a');
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener';
    a.textContent = text;
    return a;
  }

  function normalizeDomain(raw) {
    var value = raw.trim().toLowerCase();
    value = value.replace(/^[a-z]+:\/\//, '').split('/')[0].split('@').pop();
    value = value.replace(/\.$/, '');
    return value;
  }

  var DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

  async function run(domain) {
    result.setAttribute('aria-busy', 'true');
    result.replaceChildren(el('p', 'result-idle', 'Prüfe ' + domain + ' …'));
    button.disabled = true;
    button.textContent = 'Prüfe …';

    var answers = await Promise.all([
      dnsQuery('_mta-sts.' + domain, 'TXT'),
      dnsQuery(domain, 'MX'),
      dnsQuery('_smtp._tls.' + domain, 'TXT'),
      dnsQuery('_dmarc.' + domain, 'TXT'),
      fetchPolicy(domain)
    ]);

    var stsDns = answers[0], mxDns = answers[1], tlsRpt = answers[2], dmarc = answers[3], policyRes = answers[4];

    var stsRecord = null;
    stsDns.answers.forEach(function (a) {
      var v = txtValue(a.data);
      if (/^v=STSv1/i.test(v)) stsRecord = v;
    });

    var mxHosts = mxDns.answers.map(function (a) { return mxValue(a.data); }).filter(function (m) { return m.host; });

    var tlsRecord = null;
    tlsRpt.answers.forEach(function (a) {
      var v = txtValue(a.data);
      if (/^v=TLSRPTv1/i.test(v)) tlsRecord = v;
    });

    var dmarcRecord = null;
    dmarc.answers.forEach(function (a) {
      var v = txtValue(a.data);
      if (/^v=DMARC1/i.test(v)) dmarcRecord = v;
    });

    var pol = policyRes.ok ? policyRes.policy : null;

    /* --- verdict --- */
    var verdict = el('div', 'verdict');
    var verdictTitle = el('h3');
    var verdictText = el('p');

    if (stsRecord && pol) {
      if (pol.mode === 'enforce') {
        verdict.classList.add('verdict-ok');
        verdictTitle.textContent = 'MTA-STS aktiv, Modus enforce';
        verdictText.textContent = 'Absender, die MTA-STS unterstützen, stellen nur noch über TLS mit gültigem Zertifikat an die gelisteten MX-Hosts zu.';
      } else if (pol.mode === 'testing') {
        verdict.classList.add('verdict-warn');
        verdictTitle.textContent = 'MTA-STS aktiv, Modus testing';
        verdictText.textContent = 'Verstöße werden über TLS-RPT gemeldet, die Zustellung wird aber noch nicht blockiert. Der nächste Schritt wäre enforce.';
      } else if (pol.mode === 'none') {
        verdict.classList.add('verdict-bad');
        verdictTitle.textContent = 'MTA-STS abgeschaltet';
        verdictText.textContent = 'Die Policy ist veröffentlicht, steht aber auf mode: none. Absender behandeln die Domain wie jede andere.';
      } else {
        verdict.classList.add('verdict-warn');
        verdictTitle.textContent = 'Policy ohne gültigen Modus';
        verdictText.textContent = 'Der Eintrag wurde gefunden, enthält aber keinen der Werte enforce, testing oder none.';
      }
    } else if (stsRecord && !pol && policyRes.reason === 'cors') {
      verdict.classList.add('verdict-warn');
      verdictTitle.textContent = 'Policy vorhanden, im Browser nicht lesbar';
      verdictText.textContent = 'Der TXT-Eintrag ist gesetzt. Der Webserver von mta-sts.' + domain + ' erlaubt kein Lesen über Domaingrenzen hinweg (CORS), deshalb kann diese Seite den Inhalt nicht anzeigen. Öffnen Sie die Datei über den Link unten.';
    } else if (stsRecord && !pol) {
      verdict.classList.add('verdict-bad');
      verdictTitle.textContent = 'DNS-Eintrag ohne erreichbare Policy';
      verdictText.textContent = policyRes.reason === 'http'
        ? 'Die Policy-Datei antwortet mit HTTP ' + policyRes.status + '.'
        : 'Die Policy-Datei ist nicht erreichbar oder enthält kein gültiges version: STSv1.';
    } else if (!stsRecord && policyRes.ok) {
      verdict.classList.add('verdict-bad');
      verdictTitle.textContent = 'Policy ohne DNS-Eintrag';
      verdictText.textContent = 'Die Datei ist erreichbar, aber ohne den TXT-Eintrag unter _mta-sts erfahren sendende Server nichts davon.';
    } else if (mxHosts.length === 0) {
      verdict.classList.add('verdict-bad');
      verdictTitle.textContent = 'Keine MX-Records gefunden';
      verdictText.textContent = 'Für diese Domain ist kein Mailserver veröffentlicht. Prüfen Sie die Schreibweise der Domain.';
    } else {
      verdict.classList.add('verdict-warn');
      verdictTitle.textContent = 'Keine MTA-STS-Policy';
      verdictText.textContent = 'Die Domain empfängt Mail, veröffentlicht aber keine Policy. Absender können weiterhin auf unverschlüsselte Zustellung ausweichen.';
    }

    verdict.appendChild(verdictTitle);
    verdict.appendChild(verdictText);

    /* --- records --- */
    var records = el('div', 'records');

    // 1. discovery
    records.appendChild(recordCard(
      '_mta-sts · TXT',
      stsRecord ? chip('gefunden', 'ok') : chip('fehlt', 'bad'),
      pre(stsRecord || 'kein Eintrag', !stsRecord),
      stsRecord ? el('p', 'detail', 'Die id ist der Versionsstempel. Ändert sie sich, laden Absender die Policy neu.') : el('p', 'detail', 'Ohne diesen Eintrag wird die Policy-Datei von sendenden Servern nicht abgefragt.')
    ));

    // 2. policy
    var policyBody, policyChip;
    if (pol) {
      policyBody = pre('mode: ' + (pol.mode || '?') + '\nmax_age: ' + (pol.max_age || '?') + ' s\nmx: ' + pol.mx.length + ' Host(s)');
      policyChip = chip('geladen', 'ok');
    } else if (policyRes.reason === 'cors') {
      policyBody = pre('Inhalt nicht auslesbar\nCORS blockiert den Zugriff', true);
      policyChip = chip('nur direkt', 'mute');
    } else if (policyRes.reason === 'http') {
      policyBody = pre('HTTP ' + policyRes.status, true);
      policyChip = chip('Fehler', 'bad');
    } else if (policyRes.reason === 'timeout') {
      policyBody = pre('Zeitüberschreitung', true);
      policyChip = chip('Timeout', 'bad');
    } else {
      policyBody = pre('kein gültiges version: STSv1', true);
      policyChip = chip('ungültig', 'bad');
    }
    var policyDetail = el('p', 'detail');
    policyDetail.appendChild(document.createTextNode('Direkt öffnen: '));
    policyDetail.appendChild(link('https://mta-sts.' + domain + '/.well-known/mta-sts.txt', 'mta-sts.' + domain));
    records.appendChild(recordCard('Policy-Datei', policyChip, policyBody, policyDetail));

    // 3. MX match
    var mxBody = pre(mxHosts.length
      ? mxHosts.map(function (m) { return (m.prio ? m.prio + '  ' : '') + m.host; }).join('\n')
      : 'keine MX-Records', mxHosts.length === 0);

    var missing = [], extra = [];
    if (pol) {
      mxHosts.forEach(function (m) {
        if (!pol.mx.some(function (p) { return matches(p, m.host); })) missing.push(m.host);
      });
      pol.mx.forEach(function (p) {
        if (!mxHosts.some(function (m) { return matches(p, m.host); })) extra.push(p);
      });
    }
    var mxChip;
    if (!pol) mxChip = chip('nicht prüfbar', 'mute');
    else if (missing.length) mxChip = chip('abweichend', 'warn');
    else mxChip = chip('passend', 'ok');

    var mxDetail = el('p', 'detail');
    if (!pol) {
      mxDetail.textContent = 'Ohne lesbare Policy lässt sich der Abgleich nicht durchführen. Öffnen Sie die Datei über den Link oben und vergleichen Sie die mx-Zeilen von Hand.';
    } else if (missing.length) {
      mxDetail.textContent = 'Nicht in der Policy: ' + missing.join(', ') + '. Diese Hosts würden im enforce-Modus keine Mail mehr annehmen.';
    } else if (extra.length) {
      mxDetail.textContent = 'In der Policy, aber nicht im DNS: ' + extra.join(', ') + '. Meist ein Überbleibsel nach einem Providerwechsel.';
    } else {
      mxDetail.textContent = 'Alle MX-Records sind von der Policy abgedeckt.';
    }
    records.appendChild(recordCard('MX-Abgleich', mxChip, mxBody, mxDetail));

    // 4. TLS-RPT
    var tlsDetail = el('p', 'detail');
    if (tlsRecord) {
      var rua = (tlsRecord.match(/rua=([^;\s]+)/) || [])[1];
      tlsDetail.textContent = rua ? 'Berichte gehen an ' + decodeURIComponent(rua.replace(/^mailto:/, '')) + '.' : 'Berichtsadresse konnte nicht gelesen werden.';
    } else {
      tlsDetail.textContent = 'Ohne TLS-RPT bleiben fehlgeschlagene Verbindungen unsichtbar.';
    }
    records.appendChild(recordCard(
      '_smtp._tls · TXT',
      tlsRecord ? chip('aktiv', 'ok') : chip('fehlt', 'bad'),
      pre(tlsRecord || 'kein Eintrag', !tlsRecord),
      tlsDetail
    ));

    // 5. DMARC as context
    var dmarcPolicy = dmarcRecord ? (dmarcRecord.match(/\bp=(\w+)/) || [])[1] : null;
    var dmarcDetail = el('p', 'detail');
    dmarcDetail.textContent = dmarcRecord
      ? 'DMARC schützt den sichtbaren Absender, MTA-STS den Transportweg. Zwei verschiedene Ebenen.'
      : 'Kein DMARC-Eintrag. MTA-STS sichert den Transport, nicht die Absenderidentität.';
    records.appendChild(recordCard(
      '_dmarc · TXT',
      dmarcPolicy ? chip('p=' + dmarcPolicy, dmarcPolicy === 'none' ? 'warn' : 'ok') : chip('fehlt', 'mute'),
      pre(dmarcRecord || 'kein Eintrag', !dmarcRecord),
      dmarcDetail
    ));

    // 6. scope of the check
    var hostDetail = el('p', 'detail');
    hostDetail.textContent = 'Diese Seite liest DNS-Einträge und, wenn der Webserver es zulässt, die Policy-Datei. Ob die MX-Server gültige Zertifikate vorweisen und TLS aushandeln, zeigt erst ein SMTP-Verbindungstest.';
    records.appendChild(recordCard(
      'Grenzen des Checks',
      chip('nur lesend', 'mute'),
      pre('DNS + HTTPS\nkein SMTP-Handshake'),
      hostDetail
    ));

    result.replaceChildren(verdict, records);
    result.setAttribute('aria-busy', 'false');
    button.disabled = false;
    button.textContent = 'Prüfen';
  }

  function start(raw) {
    var domain = normalizeDomain(raw);
    if (!DOMAIN_RE.test(domain)) {
      result.replaceChildren(el('p', 'result-idle', 'Bitte eine gültige Domain eingeben, etwa example.com.'));
      return;
    }
    input.value = domain;
    run(domain);
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    start(input.value);
  });

  Array.prototype.forEach.call(document.querySelectorAll('[data-fill]'), function (btn) {
    btn.addEventListener('click', function () {
      input.value = btn.getAttribute('data-fill');
      start(input.value);
    });
  });

  /* Copy buttons for code blocks */
  Array.prototype.forEach.call(document.querySelectorAll('[data-copy]'), function (btn) {
    btn.addEventListener('click', function () {
      var target = document.getElementById(btn.getAttribute('data-copy'));
      if (!target) return;
      var text = target.innerText;
      var done = function () {
        var original = btn.textContent;
        btn.textContent = 'Kopiert';
        btn.classList.add('done');
        setTimeout(function () {
          btn.textContent = original;
          btn.classList.remove('done');
        }, 1800);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () {});
      } else {
        var range = document.createRange();
        range.selectNodeContents(target);
        var sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        try { document.execCommand('copy'); done(); } catch (err) {}
        sel.removeAllRanges();
      }
    });
  });

  /* Prefill from ?domain= — no navigation, so sandboxed iframes stay happy.
     Without a parameter, check the domain this site is about. */
  var initial = 'schiller.engineer';
  try {
    initial = new URLSearchParams(window.location.search).get('domain') || initial;
  } catch (err) {}
  start(initial);
})();
