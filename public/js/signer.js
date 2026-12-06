(() => {
  const boot = window.__BOOT__;
  const SCHEME_KEYS = ['v1Enabled', 'v2Enabled', 'v3Enabled', 'v31Enabled'];
  const DEFAULTS = boot.defaults;

  const $ = (id) => document.getElementById(id);

  const els = {
    form: $('sign-form'),
    apkZone: $('apk-zone'),
    apkPreview: $('apk-preview'),
    apkName: $('apk-name'),
    apkSize: $('apk-size'),
    apkRemove: $('apk-remove'),
    dropzoneText: $('dropzone-text'),
    apkInput: $('apk'),
    signingToggle: $('signing-toggle'),
    signingBody: $('signing-body'),
    signingCount: $('signing-count'),
    signingWarning: $('signing-warning'),
    signingReset: $('signing-reset'),
    aliasBox: $('alias-box'),
    aliasInput: $('v1Alias'),
    keystoreToggle: $('keystore-toggle'),
    keystoreBody: $('keystore-body'),
    keystoreBadge: $('keystore-badge'),
    keyZone: $('key-zone'),
    keyText: $('key-text'),
    keyInput: $('key'),
    certZone: $('cert-zone'),
    certText: $('cert-text'),
    certInput: $('cert'),
    signBtn: $('sign-btn'),
    signBtnText: $('sign-btn-text'),
    globalError: $('global-error'),
    globalErrorText: $('global-error-text'),
    globalErrorClose: $('global-error-close'),
    resultIdle: $('result-idle'),
    resultBusy: $('result-busy'),
    resultDone: $('result-done'),
    doneFile: $('done-file'),
    doneSize: $('done-size'),
    doneSha: $('done-sha'),
    doneSchemes: $('done-schemes'),
    doneKeystore: $('done-keystore'),
    downloadBtn: $('download-btn'),
    resetDone: $('reset-done'),
  };

  const schemeChecks = SCHEME_KEYS.map((id) => $(id));

  const state = {
    apkFile: null,
    keyFile: null,
    certFile: null,
    signing: state_defaultSigning(),
    busy: false,
    result: null,
  };

  function state_defaultSigning() {
    return {
      v1Enabled: DEFAULTS.v1Enabled,
      v2Enabled: DEFAULTS.v2Enabled,
      v3Enabled: DEFAULTS.v3Enabled,
      v31Enabled: DEFAULTS.v31Enabled,
      v1Alias: DEFAULTS.v1Alias,
    };
  }

  function show(el) {
    el.hidden = false;
  }

  function hide(el) {
    el.hidden = true;
  }

  function formatBytes(bytes) {
    if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(2)} MB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${bytes} B`;
  }

  function showError(message) {
    els.globalErrorText.textContent = message;
    show(els.globalError);
  }

  function clearError() {
    hide(els.globalError);
  }

  function setFieldError(errorId, message) {
    const errEl = $(errorId);
    if (message) {
      errEl.textContent = message;
      show(errEl);
    } else {
      hide(errEl);
    }
  }

  function renderApkPreview() {
    if (state.apkFile) {
      els.apkName.textContent = state.apkFile.name;
      els.apkSize.textContent = formatBytes(state.apkFile.size);
      hide(els.apkZone);
      show(els.apkPreview);
    } else {
      show(els.apkZone);
      hide(els.apkPreview);
    }
  }

  function renderPemZone(kind) {
    const file = kind === 'key' ? state.keyFile : state.certFile;
    const zone = kind === 'key' ? els.keyZone : els.certZone;
    const text = kind === 'key' ? els.keyText : els.certText;
    text.textContent = file ? file.name : kind === 'key' ? 'Choose key.pem' : 'Choose cert.pem';
    zone.classList.toggle('has-file', !!file);
    const active = !!state.keyFile || !!state.certFile;
    els.keystoreBadge.textContent = active ? 'custom' : 'bundled';
  }

  function renderSigning() {
    schemeChecks.forEach((box) => {
      box.checked = state.signing[box.id];
    });
    els.aliasInput.value = state.signing.v1Alias;
    if (state.signing.v1Enabled) {
      show(els.aliasBox);
    } else {
      hide(els.aliasBox);
    }
    const active = schemeChecks.filter((box) => box.checked).length;
    els.signingCount.textContent = `${active}/4`;
    const warnings = [];
    if (active === 0) warnings.push('No scheme selected. The APK will stay unsigned.');
    else if (state.signing.v3Enabled && !state.signing.v2Enabled && !state.signing.v1Enabled)
      warnings.push('v3 alone may not install on older Android versions.');
    if (warnings.length > 0) {
      els.signingWarning.textContent = warnings.join(' ');
      show(els.signingWarning);
    } else {
      hide(els.signingWarning);
    }
  }

  function renderResult() {
    hide(els.resultIdle);
    hide(els.resultBusy);
    hide(els.resultDone);
    if (state.busy) {
      show(els.resultBusy);
      return;
    }
    if (state.result) {
      show(els.resultDone);
      const r = state.result;
      els.doneFile.textContent = r.fileName;
      els.doneSize.textContent = formatBytes(r.size);
      els.doneSha.textContent = r.sha256.slice(0, 24) + '…';
      els.doneSha.title = r.sha256;
      els.doneSchemes.textContent = ['v1', 'v2', 'v3', 'v3.1']
        .filter((s, i) => [r.schemes.v1, r.schemes.v2, r.schemes.v3, r.schemes.v31][i])
        .join(', ');
      els.doneKeystore.textContent = r.keystore;
      els.downloadBtn.href = `/api/sign/${r.id}/download`;
      els.downloadBtn.setAttribute('download', r.fileName);
      return;
    }
    show(els.resultIdle);
  }

  function setBusy(busy) {
    state.busy = busy;
    els.signBtn.disabled = busy;
    els.signBtnText.textContent = busy ? 'Signing...' : 'Sign APK';
    renderResult();
  }

  function setApkFile(file) {
    if (file) {
      if (!/\.apk$/i.test(file.name)) {
        setFieldError('apk-error', 'Only .apk files are accepted.');
        return;
      }
      if (file.size > boot.maxApkSize) {
        setFieldError('apk-error', `APK is too large. The limit is ${Math.round(boot.maxApkSize / 1048576)} MB.`);
        return;
      }
    }
    setFieldError('apk-error', null);
    state.apkFile = file;
    renderApkPreview();
  }

  function setPemFile(kind, file) {
    if (file && file.size > 100 * 1024) {
      setFieldError(`${kind}-error`, 'PEM file must be 100KB or less.');
      return;
    }
    setFieldError(`${kind}-error`, null);
    if (kind === 'key') state.keyFile = file;
    else state.certFile = file;
    renderPemZone(kind);
  }

  els.apkZone.addEventListener('click', () => els.apkInput.click());
  els.apkZone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      els.apkInput.click();
    }
  });
  els.apkZone.addEventListener('dragenter', (e) => {
    e.preventDefault();
    els.apkZone.classList.add('drag');
  });
  els.apkZone.addEventListener('dragleave', () => els.apkZone.classList.remove('drag'));
  els.apkZone.addEventListener('dragover', (e) => e.preventDefault());
  els.apkZone.addEventListener('drop', (e) => {
    e.preventDefault();
    els.apkZone.classList.remove('drag');
    const file = e.dataTransfer.files?.[0];
    if (file) setApkFile(file);
  });
  els.apkInput.addEventListener('change', () => {
    setApkFile(els.apkInput.files?.[0] || null);
    els.apkInput.value = '';
  });
  els.apkRemove.addEventListener('click', () => setApkFile(null));

  els.keyZone.addEventListener('click', () => els.keyInput.click());
  els.certZone.addEventListener('click', () => els.certInput.click());
  els.keyInput.addEventListener('change', () => {
    setPemFile('key', els.keyInput.files?.[0] || null);
    els.keyInput.value = '';
  });
  els.certInput.addEventListener('change', () => {
    setPemFile('cert', els.certInput.files?.[0] || null);
    els.certInput.value = '';
  });

  els.signingToggle.addEventListener('click', () => {
    const open = els.signingBody.hidden;
    els.signingBody.hidden = !open;
    els.signingToggle.setAttribute('aria-expanded', String(open));
  });

  els.keystoreToggle.addEventListener('click', () => {
    const open = els.keystoreBody.hidden;
    els.keystoreBody.hidden = !open;
    els.keystoreToggle.setAttribute('aria-expanded', String(open));
  });

  schemeChecks.forEach((box) => {
    box.addEventListener('change', () => {
      state.signing[box.id] = box.checked;
      renderSigning();
    });
  });

  els.aliasInput.addEventListener('input', () => {
    state.signing.v1Alias = els.aliasInput.value;
  });

  els.signingReset.addEventListener('click', () => {
    state.signing = state_defaultSigning();
    renderSigning();
  });

  els.globalErrorClose.addEventListener('click', clearError);
  els.resetDone.addEventListener('click', () => {
    state.result = null;
    clearError();
    renderResult();
  });

  els.form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (state.busy) return;
    clearError();

    if (!state.apkFile) {
      setFieldError('apk-error', 'Choose an APK to sign.');
      return;
    }
    if (!!state.keyFile !== !!state.certFile) {
      const missing = state.keyFile ? 'certificate' : 'private key';
      setFieldError(state.keyFile ? 'cert-error' : 'key-error', `Add the ${missing} too.`);
      return;
    }

    const formData = new FormData();
    formData.append('apk', state.apkFile);
    if (state.keyFile) formData.append('key', state.keyFile);
    if (state.certFile) formData.append('cert', state.certFile);
    schemeChecks.forEach((box) => formData.append(box.id, String(box.checked)));
    formData.append('v1Alias', state.signing.v1Alias);

    setBusy(true);
    try {
      const res = await fetch('/api/sign', { method: 'POST', body: formData });
      const body = await res.json();
      if (!res.ok || !body.success) {
        throw new Error(body?.error || 'Signing failed');
      }
      state.result = body.data;
    } catch (err) {
      showError(err.message && err.message !== 'Failed to fetch' ? err.message : 'Signing failed');
    } finally {
      setBusy(false);
    }
  });

  renderSigning();
  renderPemZone('key');
  renderPemZone('cert');
  renderResult();
})();
