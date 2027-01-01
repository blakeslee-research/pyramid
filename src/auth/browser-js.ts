// The one inline script of the server-rendered pages (DESIGN §5.1; CSP script-src 'nonce-N'). It runs the
// WebAuthn ceremonies and the same-origin JSON POSTs, writes status text with textContent only, and never
// builds markup. Page data arrives in HTML-escaped data-* attributes. Dispatch is on <body data-page="…">.
// Source-scan constraints (§10.3): network calls go through window.fetch(…); no logging calls.
// The full not-armed advice is NOT in this static script (it is on every consent page): /authorize/decision sends it
// in `message` only after a successful passkey assertion (review R-5); it is shown with textContent like the rest.
export const WEBAUTHN_HELPERS_JS: string = String.raw`(function () {
  'use strict';
  var doc = document;
  function byId(id) { return doc.getElementById(id); }
  function setStatus(id, text) { var el = byId(id); if (el) { el.textContent = text; } }
  function toBuf(s) {
    var b = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (b.length % 4) { b += '='; }
    var bin = atob(b);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out.buffer;
  }
  function toB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function copy(o) {
    var p = {};
    for (var k in o) { if (Object.prototype.hasOwnProperty.call(o, k)) { p[k] = o[k]; } }
    return p;
  }
  function descriptors(list) {
    return (list || []).map(function (c) {
      var d = { type: 'public-key', id: toBuf(c.id) };
      if (c.transports) { d.transports = c.transports; }
      return d;
    });
  }
  function creationOptions(o) {
    var p = copy(o);
    p.challenge = toBuf(o.challenge);
    p.user = { id: toBuf(o.user.id), name: o.user.name, displayName: o.user.displayName };
    p.excludeCredentials = descriptors(o.excludeCredentials);
    return p;
  }
  function requestOptions(o) {
    var p = copy(o);
    p.challenge = toBuf(o.challenge);
    p.allowCredentials = descriptors(o.allowCredentials);
    return p;
  }
  function extResults(c) {
    try { return typeof c.getClientExtensionResults === 'function' ? c.getClientExtensionResults() : {}; } catch (e) { return {}; }
  }
  function registrationJSON(c) {
    var r = c.response;
    return {
      id: c.id, rawId: toB64u(c.rawId), type: c.type,
      response: {
        clientDataJSON: toB64u(r.clientDataJSON),
        attestationObject: toB64u(r.attestationObject),
        transports: typeof r.getTransports === 'function' ? r.getTransports() : []
      },
      clientExtensionResults: extResults(c)
    };
  }
  function assertionJSON(c) {
    var r = c.response;
    var out = {
      id: c.id, rawId: toB64u(c.rawId), type: c.type,
      response: {
        clientDataJSON: toB64u(r.clientDataJSON),
        authenticatorData: toB64u(r.authenticatorData),
        signature: toB64u(r.signature)
      },
      clientExtensionResults: extResults(c)
    };
    if (r.userHandle && r.userHandle.byteLength > 0) { out.response.userHandle = toB64u(r.userHandle); }
    return out;
  }
  function post(path, body) {
    return window.fetch(path, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    }).then(function (res) {
      return res.json().then(
        function (j) { return { ok: res.ok, status: res.status, body: j || {} }; },
        function () { return { ok: res.ok, status: res.status, body: {} }; }
      );
    });
  }
  function localPath(p) {
    return typeof p === 'string' && p.charAt(0) === '/' && p.charAt(1) !== '/' && p.charAt(1) !== '\\';
  }
  var MESSAGES = {
    not_armed: 'Not approved. Start again from your own Claude.',
    locked: 'Too many failed attempts from this network. Wait and try again later.',
    setup_locked: 'Setup is paused after too many failed attempts. Wait an hour, or set a new SETUP_TOKEN with wrangler secret put and try again.',
    invalid_assertion: 'The passkey check failed. Reload this page to try again.',
    invalid_handle: 'This consent page expired or was already used. Start again from Claude.',
    invalid_setup_token: 'The setup token is wrong.',
    setup_consumed: 'Setup was already completed with this token.',
    registration_failed: 'The passkey could not be verified. Try again.',
    no_session: 'Your owner session expired. Sign in again.',
    csrf: 'The page is out of date. Reload it and try again.',
    duplicate: 'That passkey is already enrolled.',
    too_many: 'The maximum number of passkeys is enrolled.',
    no_passkey: 'No passkey is enrolled yet.',
    passkey_needed: 'Confirm with a passkey you already use here. Reload this page to try again.'
  };
  function errorText(r) {
    var code = r && r.body && typeof r.body.error === 'string' ? r.body.error : '';
    if (code === 'not_armed' && typeof r.body.message === 'string' && r.body.message.length <= 600) { return r.body.message; }
    if (Object.prototype.hasOwnProperty.call(MESSAGES, code)) { return MESSAGES[code]; }
    return 'The request failed (HTTP ' + (r && r.status ? r.status : '?') + ').';
  }
  function failure(statusId, button) {
    return function (e) {
      if (button) { button.disabled = false; }
      setStatus(statusId, e && typeof e.status === 'number' ? errorText(e) : 'The passkey prompt was cancelled or failed.');
    };
  }
  function supported(statusId) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      setStatus(statusId, 'This browser does not support passkeys.');
      return false;
    }
    return true;
  }
  function readJsonAttr(el, name) {
    try { return JSON.parse(el.getAttribute(name) || 'null'); } catch (e) { return null; }
  }

  function consent() {
    var box = byId('ceremony');
    var approve = byId('approve');
    var deny = byId('deny');
    if (!box || !approve || !deny) { return; }
    var handle = box.getAttribute('data-handle');
    var options = readJsonAttr(box, 'data-options');
    function busy(on) { approve.disabled = on; deny.disabled = on; }
    approve.addEventListener('click', function () {
      if (!supported('status') || !options) { return; }
      busy(true);
      setStatus('status', 'Confirm with your passkey.');
      navigator.credentials.get({ publicKey: requestOptions(options) })
        .then(function (cred) { return post('/authorize/decision', { handle: handle, decision: 'approve', assertion: assertionJSON(cred) }); })
        .then(function (r) {
          if (r.ok && typeof r.body.redirectTo === 'string') {
            setStatus('status', 'Approved. Returning to Claude.');
            window.location.assign(r.body.redirectTo);
          } else {
            setStatus('status', errorText(r));
          }
        })
        .catch(function () { busy(false); setStatus('status', 'The passkey prompt was cancelled or failed. Reload this page to try again.'); });
    });
    deny.addEventListener('click', function () {
      busy(true);
      post('/authorize/decision', { handle: handle, decision: 'deny' })
        .then(function (r) {
          if (r.ok && typeof r.body.redirectTo === 'string') { window.location.assign(r.body.redirectTo); } else { setStatus('status', errorText(r)); }
        })
        .catch(function () { busy(false); setStatus('status', 'The request failed.'); });
    });
  }

  function setup() {
    var btn = byId('enroll');
    if (!btn) { return; }
    btn.addEventListener('click', function () {
      if (!supported('status')) { return; }
      var tokenEl = byId('setup-token');
      var nameEl = byId('passkey-name');
      var token = tokenEl ? tokenEl.value : '';
      var name = nameEl ? nameEl.value : '';
      btn.disabled = true;
      setStatus('status', 'Checking the setup token.');
      post('/setup/options', { setupToken: token })
        .then(function (r) {
          if (!r.ok) { throw r; }
          setStatus('status', 'Create the passkey.');
          return navigator.credentials.create({ publicKey: creationOptions(r.body.options) });
        })
        .then(function (cred) { return post('/setup/verify', { setupToken: token, name: name, response: registrationJSON(cred) }); })
        .then(function (r) {
          if (r.ok && localPath(r.body.redirectTo)) { window.location.assign(r.body.redirectTo); } else { throw r; }
        })
        .catch(failure('status', btn));
    });
  }

  function login() {
    var btn = byId('login');
    if (!btn) { return; }
    btn.addEventListener('click', function () {
      if (!supported('status')) { return; }
      btn.disabled = true;
      setStatus('status', 'Confirm with your passkey.');
      post('/owner/login/options', {})
        .then(function (r) {
          if (!r.ok) { throw r; }
          return navigator.credentials.get({ publicKey: requestOptions(r.body.options) });
        })
        .then(function (cred) { return post('/owner/login/verify', { response: assertionJSON(cred) }); })
        .then(function (r) {
          if (r.ok && localPath(r.body.redirectTo)) { window.location.assign(r.body.redirectTo); } else { throw r; }
        })
        .catch(failure('status', btn));
    });
  }

  // The confirm page of a settings change that lets Claude do more (data-stepup holds the passkey request options, bound to
  // the change's hash by the server): the passkey ceremony runs first, its answer goes into the hidden "stepup" field, then
  // the form is submitted as a normal same-origin form POST. A change that only restricts has no data-stepup and submits as is.
  function stepUp() {
    var form = byId('confirm-change');
    if (!form || !form.hasAttribute('data-stepup')) { return; }
    var options = readJsonAttr(form, 'data-stepup');
    var field = form.querySelector('input[name="stepup"]');
    var button = form.querySelector('button[type="submit"]');
    var sent = false;
    form.addEventListener('submit', function (ev) {
      if (sent) { return; }
      ev.preventDefault();
      if (!supported('stepup-status') || !options || !field) { return; }
      if (button) { button.disabled = true; }
      setStatus('stepup-status', 'Confirm with your passkey.');
      navigator.credentials.get({ publicKey: requestOptions(options) })
        .then(function (cred) {
          field.value = JSON.stringify({ challenge: options.challenge, assertion: assertionJSON(cred) });
          sent = true;
          setStatus('stepup-status', 'Saving.');
          form.submit();
        })
        .catch(function () {
          if (button) { button.disabled = false; }
          setStatus('stepup-status', 'The passkey prompt was cancelled or failed. Nothing was saved. Try again, or go back.');
        });
    });
  }

  // The action forms that need a passkey (data-passkey): the server binds the request options to exactly this form, the answer
  // goes into the hidden "stepup" field, then the form is submitted as a normal same-origin form POST.
  function passkeyForms() {
    var forms = doc.querySelectorAll('form[data-passkey]');
    for (var i = 0; i < forms.length; i++) {
      (function (f) {
        function val(name) { var el = f.querySelector('input[name="' + name + '"]'); return el ? el.value : undefined; }
        var button = f.querySelector('button[type="submit"]');
        var status = f.querySelector('.status');
        function say(text) { if (status) { status.textContent = text; } }
        var sent = false;
        f.addEventListener('submit', function (ev) {
          if (sent || ev.defaultPrevented) { return; }
          ev.preventDefault();
          if (!window.PublicKeyCredential || !navigator.credentials) { say('This browser does not support passkeys.'); return; }
          if (button) { button.disabled = true; }
          say('Confirm with your passkey.');
          post('/owner/action/options', { csrf: val('csrf'), at: val('at'), action: val('action'), credentialId: val('credentialId') })
            .then(function (r) {
              if (!r.ok) { throw r; }
              return navigator.credentials.get({ publicKey: requestOptions(r.body.options) }).then(function (cred) {
                f.querySelector('input[name="stepup"]').value = JSON.stringify({ challenge: r.body.options.challenge, assertion: assertionJSON(cred) });
                sent = true;
                say('');
                f.submit();
              });
            })
            .catch(function (e) {
              if (button) { button.disabled = false; }
              say(e && typeof e.status === 'number' ? errorText(e) : 'The passkey prompt was cancelled or failed. Nothing was changed.');
            });
        });
      })(forms[i]);
    }
  }

  // "Copy" buttons: data-copy names the element whose text is copied (the redirect address on the Provider apps page).
  function copyButtons() {
    var buttons = doc.querySelectorAll('button[data-copy]');
    for (var i = 0; i < buttons.length; i++) {
      (function (b) {
        b.addEventListener('click', function () {
          var src = byId(b.getAttribute('data-copy') || '');
          var statusId = b.getAttribute('data-status') || '';
          if (!src || !navigator.clipboard) { setStatus(statusId, 'Select the address and copy it.'); return; }
          navigator.clipboard.writeText(src.textContent || '').then(
            function () { setStatus(statusId, 'Copied.'); },
            function () { setStatus(statusId, 'Select the address and copy it.'); }
          );
        });
      })(buttons[i]);
    }
  }

  function owner() {
    var forms = doc.querySelectorAll('form[data-confirm]');
    for (var i = 0; i < forms.length; i++) {
      (function (f) {
        f.addEventListener('submit', function (ev) {
          if (!window.confirm(f.getAttribute('data-confirm') || 'Are you sure?')) { ev.preventDefault(); }
        });
      })(forms[i]);
    }
    passkeyForms();
    stepUp();
    copyButtons();
    var add = byId('add-passkey');
    if (!add) { return; }
    // Two clicks, because some browsers allow one passkey prompt per click: confirm with a passkey that is already enrolled,
    // then create the new one.
    var label = add.textContent;
    var confirmed = null;
    function startOver(e) {
      confirmed = null;
      add.textContent = label;
      failure('passkey-status', add)(e);
    }
    add.addEventListener('click', function () {
      if (!supported('passkey-status')) { return; }
      var csrf = add.getAttribute('data-csrf');
      add.disabled = true;
      if (confirmed === null) {
        setStatus('passkey-status', 'First confirm with a passkey you already use here.');
        post('/owner/passkeys/options', { csrf: csrf })
          .then(function (r) {
            if (!r.ok) { throw r; }
            return navigator.credentials.get({ publicKey: requestOptions(r.body.confirm) }).then(function (cred) {
              confirmed = { options: r.body.options, stepup: JSON.stringify({ challenge: r.body.confirm.challenge, assertion: assertionJSON(cred) }) };
              add.textContent = 'Create the new passkey';
              add.disabled = false;
              setStatus('passkey-status', 'Confirmed. Now create the new passkey.');
            });
          })
          .catch(startOver);
        return;
      }
      var nameEl = byId('new-passkey-name');
      var name = nameEl ? nameEl.value : '';
      var c = confirmed;
      setStatus('passkey-status', 'Create the new passkey.');
      navigator.credentials.create({ publicKey: creationOptions(c.options) })
        .then(function (cred) { return post('/owner/passkeys/verify', { csrf: csrf, name: name, response: registrationJSON(cred), stepup: c.stepup }); })
        .then(function (r) {
          if (r.ok && localPath(r.body.redirectTo)) { window.location.assign(r.body.redirectTo); } else { throw r; }
        })
        .catch(startOver);
    });
  }

  var page = doc.body ? doc.body.getAttribute('data-page') : null;
  if (page === 'consent') { consent(); } else if (page === 'setup') { setup(); } else if (page === 'login') { login(); } else if (page === 'owner') { owner(); }
})();`;
