/**
 * ScamShield AI - LocalStorage History Manager
 *
 * Persists message and URL scan results in browser localStorage.
 * Gracefully handles storage errors or unavailable environments.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ScamShieldStorage = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const STORAGE_KEY = 'scamshield_ai_history_v1';
  const MAX_ITEMS = 100;
  let memoryFallback = [];

  function canUseLocalStorage() {
    try {
      if (typeof window === 'undefined' || typeof window.localStorage === 'undefined') {
        return false;
      }
      const testKey = '__scamshield_test__';
      window.localStorage.setItem(testKey, '1');
      window.localStorage.removeItem(testKey);
      return true;
    } catch (_err) {
      return false;
    }
  }

  function loadHistory() {
    if (!canUseLocalStorage()) {
      return [...memoryFallback];
    }
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch (_err) {
      return [];
    }
  }

  function persistHistory(items) {
    const trimmed = items.slice(0, MAX_ITEMS);
    if (!canUseLocalStorage()) {
      memoryFallback = trimmed;
      return trimmed;
    }
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(trimmed));
    } catch (_err) {
      // Storage quota exceeded or blocked; fall back to in-memory
      memoryFallback = trimmed;
    }
    return trimmed;
  }

  function createEntry(analysisResult) {
    const previewLimit = 110;
    const rawText = analysisResult.input || '';
    const preview =
      rawText.length > previewLimit
        ? rawText.slice(0, previewLimit).trim() + '...'
        : rawText;

    const topFinding =
      analysisResult.findings && analysisResult.findings.length > 0
        ? analysisResult.findings[0].title
        : analysisResult.summary;

    return {
      id: 'scan_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      timestamp: new Date().toISOString(),
      type: analysisResult.type, // 'message' | 'url'
      inputPreview: preview,
      fullInput: rawText,
      score: analysisResult.score,
      classification: analysisResult.classification,
      findingsCount: (analysisResult.findings || []).length,
      topReason: topFinding
    };
  }

  function saveScan(analysisResult) {
    if (!analysisResult || !analysisResult.valid) return null;
    const entry = createEntry(analysisResult);
    const current = loadHistory();
    const updated = [entry, ...current];
    persistHistory(updated);
    return entry;
  }

  function deleteScan(id) {
    const current = loadHistory();
    const updated = current.filter((item) => item.id !== id);
    return persistHistory(updated);
  }

  function clearHistory() {
    if (canUseLocalStorage()) {
      try {
        window.localStorage.removeItem(STORAGE_KEY);
      } catch (_err) {
        // ignore
      }
    }
    memoryFallback = [];
    return [];
  }

  function getStats() {
    const items = loadHistory();
    const stats = {
      total: items.length,
      safe: 0,
      suspicious: 0,
      dangerous: 0,
      avgScore: 0
    };
    if (items.length === 0) return stats;

    let scoreSum = 0;
    for (const item of items) {
      scoreSum += Number(item.score) || 0;
      if (item.classification === 'Safe') stats.safe += 1;
      else if (item.classification === 'Suspicious') stats.suspicious += 1;
      else if (item.classification === 'Dangerous') stats.dangerous += 1;
    }
    stats.avgScore = Math.round(scoreSum / items.length);
    return stats;
  }

  return {
    STORAGE_KEY,
    loadHistory,
    saveScan,
    deleteScan,
    clearHistory,
    getStats
  };
});
