const test = require('node:test');
const assert = require('node:assert/strict');

const Detector = require('../js/detector.js');
const Storage = require('../js/storage.js');

test('analyzeMessage rejects empty input cleanly', () => {
  const res = Detector.analyzeMessage('   ');
  assert.equal(res.valid, false);
  assert.ok(res.error);
});

test('analyzeMessage classifies benign message as Safe with disclaimer', () => {
  const res = Detector.analyzeMessage(
    'Hey team, let us meet at 3 PM in Room 204 to review the hackathon presentation.'
  );
  assert.equal(res.valid, true);
  assert.equal(res.classification, 'Safe');
  assert.ok(res.score >= 0 && res.score < 25);
  assert.match(res.disclaimer, /does NOT guarantee/i);
});

test('analyzeMessage flags bank phishing SMS with embedded dangerous URL as Dangerous', () => {
  const res = Detector.analyzeMessage(
    'URGENT: Your Chase account has been suspended! Verify your OTP within 24 hours at http://chase-verify-security.xyz/login'
  );
  assert.equal(res.valid, true);
  assert.equal(res.classification, 'Dangerous');
  assert.ok(res.score >= 60);
  assert.ok(res.findings.length >= 3);
  assert.equal(res.extractedUrls.length, 1);
  assert.equal(res.extractedUrls[0].classification, 'Dangerous');
});

test('analyzeMessage detects gift card / crypto prize scams as Dangerous', () => {
  const res = Detector.analyzeMessage(
    'CONGRATULATIONS you won a Free iPhone! Send a $50 Apple gift card or share your crypto seed phrase immediately to claim your prize!!!'
  );
  assert.equal(res.valid, true);
  assert.equal(res.classification, 'Dangerous');
  assert.ok(res.score >= 60);
});

test('analyzeMessage detects zero-width obfuscation characters', () => {
  const res = Detector.analyzeMessage(
    'Verify your\u200B account immediately or lose access.'
  );
  assert.equal(res.valid, true);
  assert.ok(res.findings.some((f) => f.category === 'Text Obfuscation'));
});

test('analyzeUrl rejects invalid or empty URLs cleanly', () => {
  assert.equal(Detector.analyzeUrl('').valid, false);
  assert.equal(Detector.analyzeUrl('not a url with spaces').valid, false);
  assert.equal(Detector.analyzeUrl('justword').valid, false);
});

test('analyzeUrl classifies legitimate official URLs as Safe', () => {
  const official = Detector.analyzeUrl('https://accounts.google.com/signin');
  assert.equal(official.valid, true);
  assert.equal(official.classification, 'Safe');
  assert.equal(official.score, 0);

  const handleUrl = Detector.analyzeUrl('https://youtube.com/@mkbhd');
  assert.equal(handleUrl.valid, true);
  assert.equal(handleUrl.classification, 'Safe');

  const safeWords = [
    'https://apply.mit.edu',
    'https://pineapple.com',
    'https://team.notion.site'
  ];
  for (const u of safeWords) {
    const r = Detector.analyzeUrl(u);
    assert.equal(r.classification, 'Safe', `Expected ${u} to stay Safe, got ${r.classification} (${r.score})`);
  }
});

test('analyzeMessage does not falsely match brand substrings inside ordinary words', () => {
  const res = Detector.analyzeMessage(
    'Hi, I purchased the snacks for the hackathon and can bring them at 4 PM. Let me know if you need anything else!'
  );
  assert.equal(res.classification, 'Safe');
  assert.equal(res.score, 0);
});

test('analyzeUrl detects typosquatted brand + risky TLD + open redirect as Dangerous', () => {
  const res = Detector.analyzeUrl(
    'http://paypa1-security-verify.xyz/webscr/login?redirect=http://evil.tk'
  );
  assert.equal(res.valid, true);
  assert.equal(res.classification, 'Dangerous');
  assert.ok(res.score >= 60);
  assert.ok(res.findings.some((f) => f.category === 'Brand Impersonation' || f.category === 'Typosquatting'));
  assert.ok(res.findings.some((f) => f.category === 'Open Redirect Risk'));
});

test('analyzeUrl detects raw IP + non-standard port + executable payload', () => {
  const res = Detector.analyzeUrl('http://192.168.1.45:8080/update/patch.exe');
  assert.equal(res.valid, true);
  assert.equal(res.classification, 'Dangerous');
  assert.ok(res.findings.some((f) => f.category === 'Host Anomaly'));
  assert.ok(res.findings.some((f) => f.category === 'Malicious Payload Risk'));
});

test('analyzeUrl detects @ authority trick and Punycode homograph', () => {
  const atTrick = Detector.analyzeUrl('https://paypal.com@evil-login.com/auth');
  assert.equal(atTrick.valid, true);
  assert.ok(atTrick.score >= 45);
  assert.ok(atTrick.findings.some((f) => f.category === 'Authority Obfuscation'));

  const puny = Detector.analyzeUrl('https://xn--pple-43d.com/login');
  assert.equal(puny.valid, true);
  assert.ok(puny.findings.some((f) => f.category === 'Homograph Risk'));
});

test('analyzeUrl flags URL shorteners as Suspicious', () => {
  const res = Detector.analyzeUrl('https://bit.ly/3xSampleLink');
  assert.equal(res.valid, true);
  assert.equal(res.classification, 'Suspicious');
  assert.ok(res.score >= 25 && res.score < 60);
});

test('analyzeUrl flags javascript: URI schemes as Dangerous', () => {
  const res = Detector.analyzeUrl('javascript:alert(document.cookie)');
  assert.equal(res.valid, true);
  assert.equal(res.classification, 'Dangerous');
  assert.ok(res.score >= 80);
});

test('all built-in sample messages and URLs match expected classifications', () => {
  for (const sample of Detector.SAMPLES.messages) {
    const res = Detector.analyzeMessage(sample.text);
    assert.equal(res.valid, true);
    assert.equal(
      res.classification,
      sample.expected,
      `Message sample "${sample.label}" expected ${sample.expected}, got ${res.classification} (${res.score})`
    );
  }

  for (const sample of Detector.SAMPLES.urls) {
    const res = Detector.analyzeUrl(sample.url);
    assert.equal(res.valid, true);
    assert.equal(
      res.classification,
      sample.expected,
      `URL sample "${sample.label}" expected ${sample.expected}, got ${res.classification} (${res.score})`
    );
  }
});

test('Storage fallback saves, summarizes, deletes, and clears scans when localStorage is absent', () => {
  Storage.clearHistory();
  const safeRes = Detector.analyzeUrl('https://developer.mozilla.org/en-US/docs/Web/Security');
  const dangerRes = Detector.analyzeUrl('http://paypa1-verify.xyz/login.exe');

  const saved1 = Storage.saveScan(safeRes);
  const saved2 = Storage.saveScan(dangerRes);
  assert.ok(saved1 && saved2);

  const stats = Storage.getStats();
  assert.equal(stats.total, 2);
  assert.equal(stats.safe, 1);
  assert.equal(stats.dangerous, 1);

  Storage.deleteScan(saved1.id);
  assert.equal(Storage.loadHistory().length, 1);

  Storage.clearHistory();
  assert.equal(Storage.loadHistory().length, 0);
});
