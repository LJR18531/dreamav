/* DreamAV · 可选绿豆 TTS（lvdou-tts）浏览器端接入层
 *
 * 只按 lvdou-tts 公开的 WebAssembly 导出协议调用：
 * 资源目录需包含 lvdou.wasm / g2p.wasm / models/lvdou.lvd / models/g2p.zg2u
 *   - 留空资源地址时默认从 DreamAV 本地 WebUI 的 lvdou/ 目录离线加载
 *   - 语音模型 24 kHz 单声道，g2p 将中文句子转为带声调数字的拼音
 * 本文件不包含上游源码或模型，仅在用户显式开启语音朗读后按需加载。
 */
(() => {
  'use strict';

  const SR = 24000;
  const HOP = 256;
  const GAP = Math.round(SR * 0.18);
  const MAX_SENTENCES = 24;
  const FETCH_TIMEOUT_MS = 15000;
  const FILES = {
    ttsWasm: 'lvdou.wasm',
    ttsModel: 'models/lvdou.lvd',
    g2pWasm: 'g2p.wasm',
    g2pModel: 'models/g2p.zg2u',
    ttsLoad: 'tts_load',
    g2pLoad: 'g2p_load',
  };

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const state = {
    baseUrl: '',
    loading: false,
    ready: false,
    speaking: false,
    lastError: '',
    lastSynthesisMs: 0,
  };
  let engines = null;
  let loadedBase = '';
  // 两个独立 WASM 实例的 Promise；每个资源地址只加载一次。
  const enginePromises = new Map();
  let audio = null;
  let currentSource = null;
  let pendingPlayResolve = null;
  let playSeq = 0;
  let preloadSeq = 0;

  function emit() {
    try {
      document.dispatchEvent(new CustomEvent('dreamav-tts-state', {
        detail: {
          loading: state.loading,
          ready: state.ready,
          speaking: state.speaking,
          error: state.lastError,
          last_synthesis_ms: state.lastSynthesisMs,
        },
      }));
    } catch (_) { /* 页面卸载或环境不支持 CustomEvent 时忽略 */ }
  }

  const REQUIRED_EXPORTS = {
    tts: ['wasm_reset_all', 'wasm_reset', 'wasm_alloc', 'tts_load', 'tts_plan',
      'tts_pitch', 'tts_render', 'tts_ptr'],
    g2p: ['wasm_reset_all', 'wasm_reset', 'wasm_alloc', 'g2p_load', 'g2p_convert',
      'g2p_out_ptr'],
  };

  function localDefaultBase() {
    const base = (typeof document !== 'undefined' && document.baseURI)
      || (typeof location !== 'undefined' && location.href)
      || 'http://127.0.0.1/';
    try {
      return new URL('lvdou/', base).href;
    } catch (_) {
      return 'lvdou/';
    }
  }

  function normalizeBase(url) {
    const text = String(url || '').trim();
    if (!text) return localDefaultBase();
    return text.endsWith('/') ? text : `${text}/`;
  }

  function supported() {
    return typeof WebAssembly === 'object'
      && typeof WebAssembly.instantiate === 'function'
      && typeof fetch === 'function'
      && typeof (window.AudioContext || window.webkitAudioContext) === 'function';
  }

  async function fetchBytes(url) {
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS) : 0;
    try {
      const response = await fetch(url, controller ? { signal: controller.signal, cache: 'no-cache' } : { cache: 'no-cache' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return new Uint8Array(await response.arrayBuffer());
    } catch (error) {
      if (error && error.name === 'AbortError') throw new Error('请求超时');
      throw error;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async function loadEngine(baseUrl) {
    if (!supported()) throw new Error('当前浏览器不支持 WebAssembly 或 Web Audio，无法使用绿豆 TTS');
    if (enginePromises.has(baseUrl)) return enginePromises.get(baseUrl);
    const job = (async () => {
      const [ttsCode, ttsModel, g2pCode, g2pModel] = await Promise.all([
        fetchBytes(baseUrl + FILES.ttsWasm),
        fetchBytes(baseUrl + FILES.ttsModel),
        fetchBytes(baseUrl + FILES.g2pWasm),
        fetchBytes(baseUrl + FILES.g2pModel),
      ]);
      const build = async (code, model, kind, loadName, label) => {
        const { instance } = await WebAssembly.instantiate(code, {});
        const ex = instance.exports;
        const required = REQUIRED_EXPORTS[kind] || [loadName];
        const missing = required.filter((name) => !ex || typeof ex[name] !== 'function');
        if (missing.length || !ex.memory) {
          const detail = missing.length ? `缺少 ${missing.join(', ')}` : '缺少 memory';
          throw new Error(`${label} 导出接口不兼容（${detail}）`);
        }
        ex.wasm_reset_all();
        const ptr = ex.wasm_alloc(model.length);
        if (!ptr) throw new Error(`${label} 分配模型内存失败`);
        new Uint8Array(ex.memory.buffer, ptr, model.length).set(model);
        if (!ex[loadName](ptr, model.length)) throw new Error(`${label} 模型加载失败`);
        return ex;
      };
      const tts = await build(ttsCode, ttsModel, 'tts', FILES.ttsLoad, '语音模型');
      const g2p = await build(g2pCode, g2pModel, 'g2p', FILES.g2pLoad, '拼音模型');
      return { tts, g2p };
    })();
    job.catch(() => enginePromises.delete(baseUrl));
    enginePromises.set(baseUrl, job);
    return job;
  }

  function writeText(engine, text) {
    engine.wasm_reset();
    const bytes = encoder.encode(text);
    const ptr = engine.wasm_alloc(bytes.length + 1);
    if (!ptr) throw new Error('语音引擎分配文本内存失败');
    const view = new Uint8Array(engine.memory.buffer);
    view.set(bytes, ptr);
    view[ptr + bytes.length] = 0;
    return ptr;
  }

  function sentences(text) {
    return String(text || '').match(/[^\n。！？!?]+[。！？!?]*/g) || [];
  }

  function toReading(engine, text) {
    return sentences(text).map((part) => {
      const ptr = writeText(engine, part);
      const len = engine.g2p_convert(ptr);
      if (!(len > 0)) return '';
      const out = new Uint8Array(engine.memory.buffer, engine.g2p_out_ptr(), len);
      return decoder.decode(out).trim();
    }).filter((part) => /[a-z]/i.test(part)).join('\n');
  }

  function normalizeSpeechText(raw, maxChars) {
    let text = String(raw || '');
    // 去掉代码块、Markdown 装饰和链接目标，保留适合朗读的中文短句。
    text = text.replace(/```[\s\S]*?```/g, ' 代码块已省略。 ');
    text = text.replace(/`([^`]*)`/g, '$1');
    text = text.replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1');
    text = text.replace(/\[([^\]]+)\]\([^)]*\)/g, '$1');
    text = text.replace(/https?:\/\/\S+/gi, ' 链接 ');
    text = text.replace(/[*#_>~|]+/g, ' ');
    text = text.replace(/[ \t\r\f\v]+/g, ' ').replace(/\n{3,}/g, '\n\n').trim();
    const limit = Number(maxChars) > 0 ? Math.floor(Number(maxChars)) : 0;
    let truncated = false;
    if (limit && text.length > limit) {
      text = text.slice(0, limit);
      truncated = true;
    }
    return { text, truncated };
  }

  function unlock() {
    if (typeof (window.AudioContext || window.webkitAudioContext) !== 'function') return false;
    try {
      if (!audio) {
        const AC = window.AudioContext || window.webkitAudioContext;
        audio = new AC();
      }
      if (audio.state === 'suspended') audio.resume().catch(() => {});
      return true;
    } catch (_) {
      return false;
    }
  }

  function stop() {
    playSeq += 1;
    if (currentSource) {
      try {
        currentSource.onended = null;
        currentSource.stop();
        currentSource.disconnect();
      } catch (_) { /* 已结束的源忽略 */ }
      currentSource = null;
    }
    if (pendingPlayResolve) {
      const resolve = pendingPlayResolve;
      pendingPlayResolve = null;
      resolve();
    }
    state.speaking = false;
    emit();
  }

  function playPcm(pcm) {
    return new Promise((resolve, reject) => {
      if (!unlock() || !audio) {
        reject(new Error('当前环境不支持音频播放'));
        return;
      }
      const buffer = audio.createBuffer(1, pcm.length, SR);
      buffer.copyToChannel(pcm, 0);
      const source = audio.createBufferSource();
      source.buffer = buffer;
      source.connect(audio.destination);
      currentSource = source;
      pendingPlayResolve = resolve;
      state.speaking = true;
      emit();
      const finish = () => {
        if (currentSource !== source) return;
        currentSource = null;
        pendingPlayResolve = null;
        state.speaking = false;
        emit();
        resolve();
      };
      source.onended = finish;
      const start = () => {
        if (currentSource !== source) {
          finish();
          return;
        }
        try {
          source.start(0);
        } catch (error) {
          currentSource = null;
          pendingPlayResolve = null;
          state.speaking = false;
          emit();
          reject(error);
        }
      };
      if (audio.state === 'suspended') {
        audio.resume().then(start).catch(() => {
          currentSource = null;
          pendingPlayResolve = null;
          state.speaking = false;
          emit();
          reject(new Error('浏览器阻止了自动播放，请点击「朗读」按钮手动播放'));
        });
      } else {
        start();
      }
    });
  }

  // 与 lvdou-tts 的混音约定一致：干声 h + 气声 noise，按语音帧 RMS 调到
  // 约 -15 dBFS 后做 tanh 软限幅，避免长句过响或削波。
  function mixdown(dry, noise) {
    const y = new Float32Array(dry.length);
    let max = 0;
    const levels = [];
    for (let i = 0; i < y.length; i += 1) y[i] = dry[i] + noise[i];
    for (let i = 0; i + HOP <= y.length; i += HOP) {
      let sum = 0;
      for (let j = i; j < i + HOP; j += 1) sum += y[j] * y[j];
      const mean = sum / HOP;
      levels.push(mean);
      if (mean > max) max = mean;
    }
    let active = 0;
    let energy = 0;
    for (const value of levels) {
      if (value > max * 0.01) {
        active += 1;
        energy += value;
      }
    }
    const rms = Math.sqrt(energy / Math.max(1, active));
    const gain = rms > 1e-5 ? 0.17 / rms : 0;
    for (let i = 0; i < y.length; i += 1) y[i] = Math.tanh(y[i] * gain);
    return y;
  }

  async function synthesize(engine, reading, speed) {
    const parts = [];
    let synthMs = 0;
    let done = 0;
    for (const line of sentences(reading)) {
      if (done >= MAX_SENTENCES) break;
      const started = performance.now();
      const frames = engine.tts_plan(writeText(engine, line), speed);
      if (frames > 0 && engine.tts_pitch()) {
        const count = engine.tts_render(1);
        if (count > 0) {
          const dry = new Float32Array(engine.memory.buffer, engine.tts_ptr(7), count).slice();
          const noise = new Float32Array(engine.memory.buffer, engine.tts_ptr(8), count).slice();
          parts.push(mixdown(dry, noise));
        }
      }
      synthMs += performance.now() - started;
      done += 1;
    }
    if (!parts.length) return null;
    const total = parts.reduce((sum, part) => sum + part.length + GAP, -GAP);
    const pcm = new Float32Array(total);
    let at = 0;
    for (const part of parts) {
      pcm.set(part, at);
      at += part.length + GAP;
    }
    return { pcm, synthMs };
  }

  async function preload(baseUrl) {
    const base = normalizeBase(baseUrl);
    state.baseUrl = base;
    if (engines && state.ready && loadedBase === base) return { ok: true, ready: true, cached: true };
    state.loading = true;
    state.lastError = '';
    emit();
    const mine = ++preloadSeq;
    try {
      const loaded = await loadEngine(base);
      if (mine !== preloadSeq) return { ok: state.ready, ready: state.ready, stale: true };
      engines = loaded;
      loadedBase = base;
      state.ready = true;
      state.loading = false;
      emit();
      return { ok: true, ready: true, cached: false };
    } catch (error) {
      if (mine !== preloadSeq) return { ok: false, ready: false, stale: true, error: state.lastError };
      state.loading = false;
      state.ready = false;
      state.lastError = String(error && error.message ? error.message : error);
      emit();
      return { ok: false, ready: false, error: state.lastError };
    }
  }

  async function speak(rawText, options = {}) {
    stop();
    const base = normalizeBase(options.baseUrl);
    const speed = Math.min(1.6, Math.max(0.6, Number(options.speed) || 1));
    const { text, truncated } = normalizeSpeechText(rawText, options.maxChars);
    if (!text) return { ok: false, error: '没有可朗读的文本' };
    if (state.baseUrl !== base) {
      engines = null;
      state.ready = false;
      state.baseUrl = base;
    }
    const mine = ++playSeq;
    const loaded = await preload(base);
    if (mine !== playSeq) return { ok: true, cancelled: true };
    if (!loaded.ok) return { ok: false, error: loaded.error || '绿豆 TTS 加载失败' };
    state.lastError = '';
    try {
      const { tts, g2p } = engines;
      const reading = toReading(g2p, text);
      if (!reading) return { ok: false, error: '这段文本无法转换为可朗读的中文读音' };
      const out = await synthesize(tts, reading, speed);
      if (mine !== playSeq) return { ok: true, cancelled: true };
      if (!out) return { ok: false, error: '语音合成没有输出' };
      state.lastSynthesisMs = Math.round(out.synthMs);
      emit();
      await playPcm(out.pcm);
      if (mine !== playSeq) return { ok: true, cancelled: true };
      return {
        ok: true,
        chars: text.length,
        truncated,
        seconds: Math.round((out.pcm.length / SR) * 10) / 10,
        synthesis_ms: state.lastSynthesisMs,
      };
    } catch (error) {
      const message = String(error && error.message ? error.message : error);
      state.lastError = message;
      state.speaking = false;
      emit();
      return { ok: false, error: message };
    }
  }

  window.DreamAvLvdouTts = {
    supported,
    unlock,
    stop,
    preload,
    speak,
    state: () => ({ ...state }),
    normalizeSpeechText,
    localBase: localDefaultBase,
    _files: Object.freeze({ ...FILES }),
    _resetForTests() {
      stop();
      engines = null;
      loadedBase = '';
      enginePromises.clear();
      state.baseUrl = '';
      state.loading = false;
      state.ready = false;
      state.lastError = '';
      state.lastSynthesisMs = 0;
    },
  };
})();
