'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const ROOT = path.resolve(__dirname, '..');
const APP_SOURCE = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8');
const CORE_SOURCE = fs.readFileSync(path.join(ROOT, 'frontend', 'app-core.js'), 'utf8');

function extract(source, start, end) {
  const startIndex = source.indexOf(start);
  assert.notEqual(startIndex, -1, 'missing source marker: ' + start);
  const endIndex = source.indexOf(end, startIndex + start.length);
  assert.notEqual(endIndex, -1, 'missing source marker: ' + end);
  return source.slice(startIndex, endIndex);
}

const TRAFFIC_FUNCTIONS = [
  extract(APP_SOURCE, 'function trafficCaptureRequest() {', '\nconst NETWATCH_TRAFFIC_DOWNLOAD_URL_REVOKE_DELAY_MS ='),
  extract(APP_SOURCE, 'const NETWATCH_TRAFFIC_DOWNLOAD_URL_REVOKE_DELAY_MS =', '\nfunction responseFilename('),
  extract(APP_SOURCE, 'function responseFilename(', '\nasync function downloadTrafficFlows('),
  extract(APP_SOURCE, 'async function downloadTrafficFlows()', '\nfunction offlineAnalysisUrl()'),
  extract(APP_SOURCE, 'function offlineExportUrl(', '\nasync function analyzeOfflineCapture()'),
  extract(APP_SOURCE, 'async function downloadOfflineFlows()', '\nfunction buildOfflineLimitControl('),
].join('\n');

const CORE_FUNCTIONS = [
  extract(CORE_SOURCE, 'const NETWATCH_CORE_DOWNLOAD_URL_REVOKE_DELAY_MS =', '\nasync function downloadApiFile('),
  extract(CORE_SOURCE, 'async function downloadApiFile(', '\nasync function downloadReport('),
].join('\n');

function createHarness({ clickThrows = false, removeThrows = false } = {}) {
  const events = [];
  const timers = [];
  const revoked = [];
  const toasts = [];
  const button = { textContent: 'Download', disabled: false };
  const authorization = { checked: true, disabled: false };
  const status = { textContent: '', className: '' };
  const fileInput = { files: [{ name: 'synthetic.pcapng' }] };
  const anchor = {
    href: '',
    download: '',
    click() {
      events.push('click');
      if (clickThrows) throw new Error('synthetic click failure');
    },
    remove() {
      events.push('remove');
      if (removeThrows) throw new Error('synthetic remove failure');
    },
  };
  const elements = {
    '#traffic-export': button,
    '#traffic-status': status,
    '#traffic-authorized': authorization,
    '#traffic-export-format': { value: 'json' },
    '#traffic-port': { value: '' },
    '#traffic-interface': { value: 'lo' },
    '#traffic-duration': { value: '1' },
    '#traffic-limit': { value: '10' },
    '#traffic-protocol': { value: 'all' },
    '#traffic-ip': { value: '' },
    '#traffic-offline-file': fileInput,
    '#traffic-offline-authorized': authorization,
    '#traffic-offline-export': button,
    '#traffic-offline-status': status,
    '#traffic-offline-export-format': { value: 'csv' },
    '#traffic-offline-packet-limit': { value: '1000' },
    '#traffic-offline-flow-limit': { value: '100' },
  };
  const response = {
    headers: { get: () => '' },
    async blob() {
      events.push('blob');
      return { type: 'application/octet-stream' };
    },
  };
  const apiFetch = async () => {
    events.push('request');
    return response;
  };
  const context = {
    URL: {
      createObjectURL() {
        events.push('create-url');
        return 'blob:netwatch-test';
      },
      revokeObjectURL(url) {
        events.push('revoke');
        revoked.push(url);
      },
    },
    URLSearchParams,
    document: {
      querySelector(selector) {
        assert.ok(elements[selector], 'unexpected selector: ' + selector);
        return elements[selector];
      },
      createElement(tag) {
        assert.equal(tag, 'a');
        events.push('create-anchor');
        return anchor;
      },
      body: {
        appendChild() {
          events.push('append');
        },
      },
    },
    window: {
      NetWatchApi: { apiFetch },
      setTimeout(callback, delay) {
        events.push('schedule');
        timers.push({ callback, delay });
        return timers.length;
      },
    },
    apiFetch,
    setBusy(target, busy) {
      target.disabled = busy;
    },
    showToast(...args) {
      toasts.push(args);
    },
  };
  return { context, events, timers, revoked, toasts, button, authorization, status };
}

async function runDownload(kind, options = {}) {
  const harness = createHarness(options);
  const source = kind === 'report' ? CORE_FUNCTIONS : TRAFFIC_FUNCTIONS;
  vm.runInNewContext(source, harness.context, { filename: kind + '-download.js' });
  if (kind === 'live') await harness.context.downloadTrafficFlows();
  else if (kind === 'offline') await harness.context.downloadOfflineFlows();
  else {
    await harness.context.downloadApiFile(
      '/api/reports/pdf',
      'netwatch-report.pdf',
      harness.button,
      'PDF report downloaded.',
    );
  }
  return harness;
}

function assertDeferredAndRelease(harness) {
  assert.equal(harness.revoked.length, 0, 'Blob URL must not be revoked in the download task');
  const clickIndex = harness.events.indexOf('click');
  const removeIndex = harness.events.indexOf('remove');
  const scheduleIndex = harness.events.indexOf('schedule');
  assert.ok(clickIndex >= 0 && removeIndex > clickIndex && scheduleIndex > removeIndex);
  assert.equal(harness.timers.length, 1);
  assert.equal(harness.timers[0].delay, 60_000);
  harness.timers[0].callback();
  assert.deepEqual(harness.revoked, ['blob:netwatch-test']);
  assert.equal(harness.events.at(-1), 'revoke');
}

for (const kind of ['live', 'offline', 'report']) {
  test(kind + ' download keeps its Blob URL until the bounded timer fires', async () => {
    const harness = await runDownload(kind);
    assertDeferredAndRelease(harness);
    assert.equal(harness.authorization.checked, kind === 'report' ? true : false);
    assert.equal(harness.button.disabled, false);
  });

  test(kind + ' download still schedules cleanup when anchor.click throws', async () => {
    const harness = await runDownload(kind, { clickThrows: true });
    assertDeferredAndRelease(harness);
    assert.equal(harness.authorization.checked, true);
    if (kind === 'report') {
      assert.ok(harness.toasts.some((toast) => toast[0] === 'synthetic click failure' && toast[1] === 'error'));
    } else {
      assert.match(harness.status.textContent, /synthetic click failure/);
      assert.equal(harness.status.className, 'form-status error');
    }
    assert.equal(harness.button.disabled, false);
  });
}

test('report download schedules cleanup even if temporary-anchor removal throws', async () => {
  const harness = await runDownload('report', { removeThrows: true });
  assertDeferredAndRelease(harness);
  assert.ok(harness.toasts.some((toast) => toast[0] === 'synthetic remove failure' && toast[1] === 'error'));
});
