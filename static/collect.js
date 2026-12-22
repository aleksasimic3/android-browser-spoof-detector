// Collects raw signals only. All judgement happens on the server.
const safe = (fn, fallback = null) => { try { return fn(); } catch { return fallback; } };
const timeout = (p, ms, fallback) => Promise.race([p, new Promise(r => setTimeout(() => r(fallback), ms))]);

function findPatched() {
  const out = [];
  const nativeToString = Function.prototype.toString;
  const isNative = f => typeof f === 'function' && /\{\s*\[native code\]\s*\}$/.test(nativeToString.call(f));
  const getters = {
    Navigator: ['userAgent', 'platform', 'maxTouchPoints', 'userAgentData', 'hardwareConcurrency', 'webdriver'],
    Screen: ['width', 'height'],
  };
  for (const [iface, props] of Object.entries(getters)) {
    const proto = window[iface]?.prototype;
    const instance = iface === 'Navigator' ? navigator : screen;
    for (const p of props) {
      if (Object.getOwnPropertyDescriptor(instance, p)) out.push(`${iface}.${p} (own property)`);
      const d = proto && Object.getOwnPropertyDescriptor(proto, p);
      if (d && !isNative(d.get)) out.push(`${iface}.${p}`);
    }
  }
  const methods = {
    'Function.toString': Function.prototype.toString,
    matchMedia: window.matchMedia,
    getUserMedia: window.MediaDevices?.prototype.getUserMedia,
    enumerateDevices: window.MediaDevices?.prototype.enumerateDevices,
    getSettings: window.MediaStreamTrack?.prototype.getSettings,
    getParameter: window.WebGLRenderingContext?.prototype.getParameter,
  };
  for (const [name, f] of Object.entries(methods)) if (f && !isNative(f)) out.push(name);
  for (const m of ['getUserMedia', 'enumerateDevices']) {
    if (navigator.mediaDevices && Object.getOwnPropertyDescriptor(navigator.mediaDevices, m)) out.push(`mediaDevices.${m} (own property)`);
  }
  return out;
}

function webgl() {
  const gl = document.createElement('canvas').getContext('webgl');
  if (!gl) return {};
  const dbg = gl.getExtension('WEBGL_debug_renderer_info');
  return {
    vendor: gl.getParameter(dbg ? dbg.UNMASKED_VENDOR_WEBGL : gl.VENDOR),
    renderer: gl.getParameter(dbg ? dbg.UNMASKED_RENDERER_WEBGL : gl.RENDERER),
    mediumpPrecision: gl.getShaderPrecisionFormat(gl.FRAGMENT_SHADER, gl.MEDIUM_FLOAT).precision,
    astc: !!gl.getExtension('WEBGL_compressed_texture_astc'),
  };
}

function fonts() {
  const ctx = document.createElement('canvas').getContext('2d');
  const width = font => { ctx.font = `72px ${font}`; return ctx.measureText('mmmmmmmmlliWQ@').width; };
  return ['Segoe UI', 'Calibri', 'Consolas', 'MS Gothic', 'Helvetica Neue', 'Menlo'].filter(f =>
    ['monospace', 'serif'].some(base => width(`"${f}", ${base}`) !== width(base)));
}

function motion() {
  return new Promise(resolve => {
    let events = 0, gravity = null;
    const on = e => {
      const g = e.accelerationIncludingGravity;
      if (g && g.x !== null) { events++; gravity = Math.round(Math.hypot(g.x, g.y, g.z) * 100) / 100; }
    };
    addEventListener('devicemotion', on);
    setTimeout(() => { removeEventListener('devicemotion', on); resolve({ events, gravity }); }, 1200);
  });
}

function workerView() {
  const src = `onmessage = () => {
    let renderer = null;
    try {
      const gl = new OffscreenCanvas(1, 1).getContext('webgl');
      const d = gl.getExtension('WEBGL_debug_renderer_info');
      renderer = gl.getParameter(d ? d.UNMASKED_RENDERER_WEBGL : gl.RENDERER);
    } catch {}
    postMessage({ userAgent: navigator.userAgent, platform: navigator.platform,
      hardwareConcurrency: navigator.hardwareConcurrency,
      uaPlatform: navigator.userAgentData?.platform, renderer });
  };`;
  return timeout(new Promise(resolve => {
    try {
      const w = new Worker(URL.createObjectURL(new Blob([src], { type: 'text/javascript' })));
      w.onmessage = e => { resolve(e.data); w.terminate(); };
      w.onerror = () => resolve({ error: 'worker failed' });
      w.postMessage(0);
    } catch (e) { resolve({ error: String(e) }); }
  }), 3000, { error: 'worker timeout' });
}

function iframeView() {
  return safe(() => {
    const f = document.createElement('iframe');
    f.style.display = 'none';
    document.body.append(f);
    const n = f.contentWindow.navigator;
    const out = { userAgent: n.userAgent, platform: n.platform, hardwareConcurrency: n.hardwareConcurrency, uaPlatform: n.userAgentData?.platform };
    f.remove();
    return out;
  }, { error: 'iframe blocked' });
}

async function camera() {
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user' } });
    const track = stream.getVideoTracks()[0];
    const video = document.createElement('video');
    video.muted = true; video.playsInline = true; video.srcObject = stream;
    await video.play();
    let frames = 0, measuredFps = null;
    if (video.requestVideoFrameCallback) {
      const tick = () => { frames++; video.requestVideoFrameCallback(tick); };
      video.requestVideoFrameCallback(tick);
      await new Promise(r => setTimeout(r, 2000));
      measuredFps = frames / 2;
    }
    const s = track.getSettings();
    const devices = await navigator.mediaDevices.enumerateDevices();
    return { label: track.label, facingMode: s.facingMode, width: s.width, height: s.height, measuredFps,
      videoInputs: devices.filter(d => d.kind === 'videoinput').map(d => d.label) };
  } catch (e) {
    return { error: `${e.name}: ${e.message}` };
  } finally {
    stream?.getTracks().forEach(t => t.stop());
  }
}

export async function collect({ withCamera = false } = {}) {
  const patched = findPatched(); // run first, before anything else touches these APIs
  const n = navigator;
  const uaData = n.userAgentData ? {
    platform: n.userAgentData.platform, mobile: n.userAgentData.mobile, brands: n.userAgentData.brands,
    ...await timeout(n.userAgentData.getHighEntropyValues(
      ['architecture', 'bitness', 'model', 'platformVersion', 'fullVersionList']).catch(() => ({})), 2000, {}),
  } : null;
  const mq = q => matchMedia(q).matches;
  const sb = document.createElement('div');
  sb.style.cssText = 'width:100px;height:100px;overflow:scroll;position:absolute;top:-999px';
  document.body.append(sb);
  const scrollbar = sb.offsetWidth - sb.clientWidth;
  sb.remove();
  const [worker, motionData] = await Promise.all([workerView(), motion()]);
  return {
    navigator: { userAgent: n.userAgent, platform: n.platform, vendor: n.vendor, maxTouchPoints: n.maxTouchPoints,
      hardwareConcurrency: n.hardwareConcurrency, deviceMemory: n.deviceMemory, languages: n.languages,
      webdriver: n.webdriver, pdfViewerEnabled: n.pdfViewerEnabled, connectionType: n.connection?.type },
    uaData,
    screen: { width: screen.width, height: screen.height, dpr: devicePixelRatio, scrollbar, orientation: screen.orientation?.type },
    media: { coarse: mq('(pointer: coarse)'), hover: mq('(hover: hover)'), anyFine: mq('(any-pointer: fine)') },
    features: { contacts: 'contacts' in n && 'ContactsManager' in window },
    webgl: safe(webgl, {}),
    fonts: safe(fonts, []),
    motion: motionData,
    worker,
    iframe: iframeView(),
    tamper: {
      patched,
      automationGlobals: Object.getOwnPropertyNames(window).concat(Object.getOwnPropertyNames(document))
        .filter(k => /^(\$cdc_|\$wdc_|__playwright|__pw_|__puppeteer|__selenium|__webdriver|_phantom|callPhantom)/i.test(k)),
    },
    camera: withCamera ? await camera() : null,
  };
}
