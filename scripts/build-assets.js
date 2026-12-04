#!/usr/bin/env node
'use strict';

/**
 * InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe) — Zero-Dependency Visual Asset Generator
 *
 * Pure Node.js (`fs`, `path`, `zlib`, `crypto`) deterministic generator for InfraSmith's authentic
 * Dark-Only 2 a.m. NOC / Grafana Wall visual identity (`#06090D` obsidian slate, `#22C55E`
 * healthy probe green, `#38BDF8` telemetry cyan, `#F59E0B` FinOps amber) paired with Didot
 * `C✦` / `Crew✦` display typography harmony, plus high-contrast light-surface compatibility
 * variants (`*-light.svg`) for light documentation canvases.
 *
 * Outputs (22 vendored assets):
 *   - Logos:  assets/logo{,-dark,-light,-zack-dark,-zoe-dark}.svg
 *   - Badges: assets/badge{,-dark,-light,-zack-dark,-zoe-dark}.svg
 *   - Seals:  assets/seal{,-dark,-light,-zack-dark,-zoe-dark}.svg
 *   - Icons:  assets/icons/icon-{zack,zoe}.svg, assets/icons/icon{,-zack,-zoe}-512.png
 *   - ICOs:   assets/favicon.ico, favicon.ico
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const ROOT = path.resolve(__dirname, '..');
const MONO_FONT_FAMILY =
  "'SFMono-Regular', Menlo, 'DejaVu Sans Mono', 'Liberation Mono', Consolas, 'Courier New', monospace";

const PALETTE = {
  dark: {
    bg: '#06090D',
    panel: '#0B1117',
    panelAlt: '#101824',
    grid: '#182433',
    border: '#1E2D3D',
    ink: '#F8FAFC',
    muted: '#94A3B8',
    green: '#22C55E',
    cyan: '#38BDF8',
    amber: '#F59E0B',
  },
  light: {
    bg: '#F8FAFC',
    panel: '#FFFFFF',
    panelAlt: '#F1F5F9',
    grid: '#E2E8F0',
    border: '#CBD5E1',
    ink: '#06090D',
    muted: '#334155',
    green: '#15803D',
    cyan: '#0369A1',
    amber: '#B45309',
  },
};

const NORTH_STAR_PATH =
  'M12 1 C13.5 8.5 15.5 10.5 21.5 12 C15.5 13.5 13.5 15.5 12 23 C10.5 15.5 8.5 13.5 2.5 12 C8.5 10.5 10.5 8.5 12 1 Z';

function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function assertSafeXmlComment(text) {
  const str = String(text);
  if (str.includes('--') || str.endsWith('-')) {
    throw new Error(`Invalid XML comment content: ${JSON.stringify(str)}`);
  }
  return str;
}

function xmlComment(text) {
  return `<!-- ${assertSafeXmlComment(text)} -->`;
}

function safeIdSegment(value, fallback) {
  const str = String(value || '');
  return /^[a-z0-9-]+$/.test(str) ? str : fallback;
}

function getVariantSpec(surface, persona) {
  const normalizedSurface = surface === 'light' ? 'light' : 'dark';
  const p = PALETTE[normalizedSurface];
  if (persona === 'zack') {
    return {
      ...p,
      surface: normalizedSurface,
      persona: 'zack',
      primary: p.green,
      secondary: p.cyan,
      tertiary: p.amber,
      subtitle: 'ZERO-DOWNTIME ZACK · SHIP & RUN SRE',
      shortTag: 'ZACK · PROBE GREEN',
      glyphLetter: 'Z',
      metricLine: 'IAC 0-DRIFT · ROLLBACK <60S · FINOPS CAPPED',
    };
  }
  if (persona === 'zoe') {
    return {
      ...p,
      surface: normalizedSurface,
      persona: 'zoe',
      primary: p.cyan,
      secondary: p.amber,
      tertiary: p.green,
      subtitle: 'ZERO-DOWNTIME ZOE · ENCLAVE & SRE LEAD',
      shortTag: 'ZOE · TELEMETRY CYAN',
      glyphLetter: 'Z',
      metricLine: 'ENCLAVE LOCKED · CANARY PROBE · FINOPS CAPPED',
    };
  }
  return {
    ...p,
    surface: normalizedSurface,
    persona: 'crew',
    primary: p.green,
    secondary: p.cyan,
    tertiary: p.amber,
    subtitle: 'ZERO-DOWNTIME ZACK / ZOE · SHIP & RUN SRE',
    shortTag: '2 A.M. NOC · CREW✦',
    glyphLetter: 'I',
    metricLine: 'IAC-REPRODUCIBLE · OBSERVABLE-OR-ROLLBACK · FINOPS-CAPPED',
  };
}

function renderLogoSvg(surface, persona) {
  const v = getVariantSpec(surface, persona);
  const safeSurface = v.surface === 'light' ? 'light' : 'dark';
  const safePersona = safeIdSegment(v.persona, 'crew');
  const idPrefix = `is-logo-${safeSurface}-${safePersona}`;
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 160" width="640" height="160" role="img" aria-label="InfraSmith ${escapeXml(v.subtitle)}">`,
    '  <defs>',
    `    <linearGradient id="${idPrefix}-bg" x1="0" y1="0" x2="1" y2="1">`,
    `      <stop offset="0%" stop-color="${v.panel}"/>`,
    `      <stop offset="100%" stop-color="${v.bg}"/>`,
    '    </linearGradient>',
    `    <linearGradient id="${idPrefix}-accent" x1="0" y1="0" x2="1" y2="0">`,
    `      <stop offset="0%" stop-color="${v.primary}"/>`,
    `      <stop offset="55%" stop-color="${v.secondary}"/>`,
    `      <stop offset="100%" stop-color="${v.tertiary}"/>`,
    '    </linearGradient>',
    `    <pattern id="${idPrefix}-grid" width="24" height="24" patternUnits="userSpaceOnUse">`,
    `      <path d="M 24 0 L 0 0 0 24" fill="none" stroke="${v.grid}" stroke-width="0.8" opacity="0.65"/>`,
    '    </pattern>',
    '  </defs>',
    `  <rect x="2" y="2" width="636" height="156" rx="18" fill="url(#${idPrefix}-bg)" stroke="${v.border}" stroke-width="2"/>`,
    `  <rect x="3" y="3" width="634" height="154" rx="17" fill="url(#${idPrefix}-grid)"/>`,
    `  <rect x="20" y="16" width="600" height="3" rx="1.5" fill="url(#${idPrefix}-accent)"/>`,
    `  ${xmlComment('Left NOC Crest Emblem')}`,
    '  <g transform="translate(30, 32)">',
    `    <rect x="0" y="0" width="96" height="96" rx="20" fill="${v.panelAlt}" stroke="${v.border}" stroke-width="1.8"/>`,
    `    <polygon points="48,10 81,29 81,67 48,86 15,67 15,29" fill="none" stroke="${v.primary}" stroke-width="2.4"/>`,
    `    <polygon points="48,18 74,33 74,63 48,78 22,63 22,33" fill="none" stroke="${v.secondary}" stroke-width="1.2" opacity="0.75"/>`,
    `    <polyline points="20,52 33,52 39,35 47,65 55,41 61,52 76,52" fill="none" stroke="${v.primary}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>`,
    `    <circle cx="76" cy="52" r="3.2" fill="${v.primary}"/>`,
    `    <g transform="translate(58, 13) scale(0.95)">`,
    `      <path d="${NORTH_STAR_PATH}" fill="${v.tertiary}"/>`,
    '    </g>',
    '  </g>',
    `  ${xmlComment('Didot House Wordmark & Telemetry Readout')}`,
    `  <text x="148" y="79" font-family="Didot, 'Bodoni MT', 'Playfair Display', Georgia, serif" font-size="48" font-weight="700" letter-spacing="1.2" fill="${v.ink}">InfraSmith</text>`,
    '  <g transform="translate(396, 44) scale(0.85)">',
    `    <path d="${NORTH_STAR_PATH}" fill="${v.tertiary}"/>`,
    '  </g>',
    `  <text x="424" y="62" font-family="Didot, 'Bodoni MT', Georgia, serif" font-size="18" font-weight="700" letter-spacing="1.6" fill="${v.muted}">Crew</text>`,
    `  <rect x="478" y="45" width="136" height="22" rx="11" fill="${v.panelAlt}" stroke="${v.primary}" stroke-width="1.2"/>`,
    `  <circle cx="493" cy="56" r="4" fill="${v.primary}"/>`,
    `  <text x="504" y="60" font-family="${MONO_FONT_FAMILY}" font-size="10.5" font-weight="700" fill="${v.ink}">${escapeXml(v.shortTag)}</text>`,
    `  <text x="150" y="106" font-family="${MONO_FONT_FAMILY}" font-size="12.5" font-weight="700" letter-spacing="1.4" fill="${v.secondary}">${escapeXml(v.subtitle)}</text>`,
    `  <text x="150" y="131" font-family="${MONO_FONT_FAMILY}" font-size="10.5" letter-spacing="0.8" fill="${v.muted}">${escapeXml(v.metricLine)}</text>`,
    '</svg>',
  ].join('\n');
}

function renderBadgeSvg(surface, persona) {
  const v = getVariantSpec(surface, persona);
  const label =
    v.persona === 'zack'
      ? 'Zero-Downtime Zack'
      : v.persona === 'zoe'
        ? 'Zero-Downtime Zoe'
        : 'InfraSmith';
  const rightText =
    v.persona === 'zack'
      ? 'IAC · <60S ROLLBACK · CAP'
      : v.persona === 'zoe'
        ? 'ENCLAVE · CANARY · CAP'
        : 'IAC · ROLLBACK · FINOPS';

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 44" width="360" height="44" role="img" aria-label="${escapeXml(label)} ${escapeXml(rightText)}">`,
    `  <rect x="1" y="1" width="358" height="42" rx="10" fill="${v.bg}" stroke="${v.border}" stroke-width="1.6"/>`,
    `  <rect x="2" y="2" width="166" height="40" rx="9" fill="${v.panel}"/>`,
    `  <line x1="168" y1="6" x2="168" y2="38" stroke="${v.border}" stroke-width="1.2"/>`,
    `  <circle cx="18" cy="22" r="5" fill="${v.primary}"/>`,
    `  <g transform="translate(26, 13) scale(0.72)">`,
    `    <path d="${NORTH_STAR_PATH}" fill="${v.tertiary}"/>`,
    '  </g>',
    `  <text x="48" y="26.5" font-family="Didot, 'Bodoni MT', Georgia, serif" font-size="14.5" font-weight="700" fill="${v.ink}">${escapeXml(label)}</text>`,
    `  <text x="180" y="26" font-family="${MONO_FONT_FAMILY}" font-size="10.5" font-weight="700" letter-spacing="0.6" fill="${v.secondary}">${escapeXml(rightText)}</text>`,
    '</svg>',
  ].join('\n');
}

function renderSealSvg(surface, persona) {
  const v = getVariantSpec(surface, persona);
  const safeSurface = v.surface === 'light' ? 'light' : 'dark';
  const safePersona = safeIdSegment(v.persona, 'crew');
  const idPrefix = `is-seal-${safeSurface}-${safePersona}`;
  const bottomTag =
    v.persona === 'zack'
      ? 'ZERO-DOWNTIME ZACK'
      : v.persona === 'zoe'
        ? 'ZERO-DOWNTIME ZOE'
        : 'SHIP & RUN · CREW✦';

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 240" width="240" height="240" role="img" aria-label="InfraSmith Verified Seal ${escapeXml(bottomTag)}">`,
    '  <defs>',
    `    <linearGradient id="${idPrefix}-ring" x1="0" y1="0" x2="1" y2="1">`,
    `      <stop offset="0%" stop-color="${v.primary}"/>`,
    `      <stop offset="50%" stop-color="${v.secondary}"/>`,
    `      <stop offset="100%" stop-color="${v.tertiary}"/>`,
    '    </linearGradient>',
    '  </defs>',
    `  <circle cx="120" cy="120" r="114" fill="${v.bg}" stroke="url(#${idPrefix}-ring)" stroke-width="4"/>`,
    `  <circle cx="120" cy="120" r="102" fill="${v.panel}" stroke="${v.border}" stroke-width="1.5" stroke-dasharray="5 4"/>`,
    `  <polygon points="120,38 188,77 188,155 120,194 52,155 52,77" fill="${v.panelAlt}" stroke="${v.primary}" stroke-width="2.2"/>`,
    `  <polyline points="62,120 88,120 99,90 115,146 131,98 144,120 178,120" fill="none" stroke="${v.primary}" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/>`,
    `  <circle cx="178" cy="120" r="4.5" fill="${v.primary}"/>`,
    '  <g transform="translate(106, 52) scale(1.15)">',
    `    <path d="${NORTH_STAR_PATH}" fill="${v.tertiary}"/>`,
    '  </g>',
    `  <text x="120" y="96" text-anchor="middle" font-family="Didot, 'Bodoni MT', Georgia, serif" font-size="16" font-weight="700" letter-spacing="1.2" fill="${v.ink}">INFRASMITH</text>`,
    `  <text x="120" y="156" text-anchor="middle" font-family="${MONO_FONT_FAMILY}" font-size="9.5" font-weight="700" letter-spacing="0.9" fill="${v.secondary}">${escapeXml(bottomTag)}</text>`,
    `  <text x="120" y="172" text-anchor="middle" font-family="${MONO_FONT_FAMILY}" font-size="8.5" letter-spacing="0.8" fill="${v.muted}">IAC · ROLLBACK · FINOPS</text>`,
    '</svg>',
  ].join('\n');
}

function renderIconSvg(persona) {
  const v = getVariantSpec('dark', persona);
  const safePersona = safeIdSegment(v.persona, 'crew');
  const idPrefix = `is-icon-${safePersona}`;
  const label = v.persona === 'zoe' ? 'Zero-Downtime Zoe Icon' : 'Zero-Downtime Zack Icon';
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="InfraSmith ${escapeXml(label)}">`,
    '  <defs>',
    `    <linearGradient id="${idPrefix}-bg" x1="0" y1="0" x2="1" y2="1">`,
    '      <stop offset="0%" stop-color="#101824"/>',
    '      <stop offset="100%" stop-color="#06090D"/>',
    '    </linearGradient>',
    `    <linearGradient id="${idPrefix}-ring" x1="0" y1="0" x2="1" y2="1">`,
    `      <stop offset="0%" stop-color="${v.primary}"/>`,
    `      <stop offset="55%" stop-color="${v.secondary}"/>`,
    `      <stop offset="100%" stop-color="${v.tertiary}"/>`,
    '    </linearGradient>',
    '  </defs>',
    `  <rect x="20" y="20" width="472" height="472" rx="108" fill="url(#${idPrefix}-bg)" stroke="#1E2D3D" stroke-width="6"/>`,
    `  ${xmlComment('Subtle 2 a.m. NOC grid')}`,
    '  <g stroke="#182433" stroke-width="2" opacity="0.6">',
    '    <line x1="60" y1="140" x2="452" y2="140"/>',
    '    <line x1="60" y1="256" x2="452" y2="256"/>',
    '    <line x1="60" y1="372" x2="452" y2="372"/>',
    '    <line x1="140" y1="60" x2="140" y2="452"/>',
    '    <line x1="256" y1="60" x2="256" y2="452"/>',
    '    <line x1="372" y1="60" x2="372" y2="452"/>',
    '  </g>',
    `  <polygon points="256,64 416,156 416,356 256,448 96,356 96,156" fill="#0B1117" stroke="url(#${idPrefix}-ring)" stroke-width="14" stroke-linejoin="round"/>`,
    `  <polygon points="256,96 388,172 388,340 256,416 124,340 124,172" fill="none" stroke="${v.secondary}" stroke-width="4" opacity="0.55"/>`,
    `  ${xmlComment('Live zero-downtime readiness probe waveform')}`,
    `  <polyline points="118,266 184,266 212,188 248,334 286,204 318,266 394,266" fill="none" stroke="${v.primary}" stroke-width="18" stroke-linecap="round" stroke-linejoin="round"/>`,
    `  <circle cx="394" cy="266" r="14" fill="${v.primary}"/>`,
    `  ${xmlComment('Crew Polaris North Star (✦)')}`,
    '  <g transform="translate(306, 98) scale(3.4)">',
    `    <path d="${NORTH_STAR_PATH}" fill="${v.tertiary}"/>`,
    '  </g>',
    `  ${xmlComment('Didot C✦ / Z monogram pill')}`,
    `  <text x="256" y="400" text-anchor="middle" font-family="Didot, 'Bodoni MT', Georgia, serif" font-size="38" font-weight="700" letter-spacing="4" fill="#F8FAFC">${v.persona === 'zoe' ? 'ZOE' : 'ZACK'}</text>`,
    '</svg>',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Pure-JS Anti-Aliased RGBA Rasterizer + Lossless PNG & Multi-Res ICO Encoders
// ---------------------------------------------------------------------------

function clampByte(v) {
  return v <= 0 ? 0 : v >= 255 ? 255 : Math.round(v);
}

function hexToRgb(hex) {
  const clean = hex.replace('#', '');
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function distToSegment(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const len2 = dx * dx + dy * dy;
  if (len2 <= 1e-9) return Math.hypot(px - x1, py - y1);
  let t = ((px - x1) * dx + (py - y1) * dy) / len2;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function pointInPolygon(px, py, pts) {
  let inside = false;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const xi = pts[i][0];
    const yi = pts[i][1];
    const xj = pts[j][0];
    const yj = pts[j][1];
    if ((yi > py) !== (yj > py) && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) {
      inside = !inside;
    }
  }
  return inside;
}

function distToPolygonEdges(px, py, pts) {
  let minD = Infinity;
  for (let i = 0; i < pts.length; i++) {
    const a = pts[i];
    const b = pts[(i + 1) % pts.length];
    const d = distToSegment(px, py, a[0], a[1], b[0], b[1]);
    if (d < minD) minD = d;
  }
  return minD;
}

function distToPolyline(px, py, pts) {
  let minD = Infinity;
  for (let i = 0; i < pts.length - 1; i++) {
    const d = distToSegment(px, py, pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1]);
    if (d < minD) minD = d;
  }
  return minD;
}

function buildNorthStarPoly(cx, cy, radius) {
  const pts = [];
  const steps = 64;
  for (let i = 0; i < steps; i++) {
    const theta = (i / steps) * Math.PI * 2;
    const c = Math.cos(theta);
    const s = Math.sin(theta);
    // Astroid-like concave 4-point Polaris North Star
    const r = radius / Math.pow(Math.pow(Math.abs(c), 0.62) + Math.pow(Math.abs(s), 0.62), 1.48);
    pts.push([cx + r * c, cy + r * s]);
  }
  return pts;
}

function renderIconRgba(size, variant = 'crew') {
  const rgba = new Uint8Array(size * size * 4);
  const v = getVariantSpec('dark', variant);
  const primaryRgb = hexToRgb(v.primary);
  const secondaryRgb = hexToRgb(v.secondary);
  const tertiaryRgb = hexToRgb(v.tertiary);

  const hexOuter = [
    [256, 64],
    [416, 156],
    [416, 356],
    [256, 448],
    [96, 356],
    [96, 156],
  ];
  const hexInner = [
    [256, 100],
    [384, 174],
    [384, 338],
    [256, 412],
    [128, 338],
    [128, 174],
  ];
  const wavePts = [
    [122, 268],
    [186, 268],
    [214, 188],
    [250, 336],
    [288, 204],
    [318, 268],
    [390, 268],
  ];
  const starCenter = [342, 140];
  const starPoly = buildNorthStarPoly(starCenter[0], starCenter[1], 44);

  const scale = 512 / size;
  const aa = Math.max(1.2, 1.5 * scale);
  const halfSq = 236;

  for (let py = 0; py < size; py++) {
    const y = (py + 0.5) * scale;
    for (let px = 0; px < size; px++) {
      const x = (px + 0.5) * scale;
      const dxSq = Math.abs(x - 256) / halfSq;
      const dySq = Math.abs(y - 256) / halfSq;
      const sqMetric = Math.pow(dxSq, 4.6) + Math.pow(dySq, 4.6);
      const sqAa = Math.max(0.02, (2.2 * scale) / halfSq);
      const alphaSq = Math.max(0, Math.min(1, (1 + sqAa - sqMetric) / (2 * sqAa)));
      if (alphaSq <= 0) continue;

      // Obsidian slate 2 a.m. NOC gradient (#101824 -> #06090D)
      const t = Math.max(0, Math.min(1, (x * 0.45 + y * 0.55) / 512));
      let r = 16 * (1 - t) + 6 * t;
      let g = 24 * (1 - t) + 9 * t;
      let b = 36 * (1 - t) + 13 * t;

      // Subtle NOC gridlines
      const gx = Math.min(Math.abs(x - 140), Math.abs(x - 256), Math.abs(x - 372));
      const gy = Math.min(Math.abs(y - 140), Math.abs(y - 256), Math.abs(y - 372));
      if (gx < 1.6 || gy < 1.6) {
        r = r * 0.65 + 24 * 0.35;
        g = g * 0.65 + 36 * 0.35;
        b = b * 0.65 + 51 * 0.35;
      }

      // Inner dark hex surface
      if (pointInPolygon(x, y, hexOuter)) {
        r = r * 0.35 + 11 * 0.65;
        g = g * 0.35 + 17 * 0.65;
        b = b * 0.35 + 23 * 0.65;
      }

      // Outer gradient hex shield stroke
      const dHexOut = distToPolygonEdges(x, y, hexOuter);
      const hexStrokeCov = Math.max(0, Math.min(1, (7.5 + aa - dHexOut) / (2 * aa)));
      if (hexStrokeCov > 0) {
        const gt = Math.max(0, Math.min(1, (x + y - 160) / 700));
        const sr = primaryRgb[0] * (1 - gt) + secondaryRgb[0] * gt;
        const sg = primaryRgb[1] * (1 - gt) + secondaryRgb[1] * gt;
        const sb = primaryRgb[2] * (1 - gt) + secondaryRgb[2] * gt;
        r = r * (1 - hexStrokeCov) + sr * hexStrokeCov;
        g = g * (1 - hexStrokeCov) + sg * hexStrokeCov;
        b = b * (1 - hexStrokeCov) + sb * hexStrokeCov;
      }

      // Secondary inner telemetry ring
      const dHexIn = distToPolygonEdges(x, y, hexInner);
      const hexInCov = Math.max(0, Math.min(1, (2.2 + aa - dHexIn) / (2 * aa))) * 0.55;
      if (hexInCov > 0) {
        r = r * (1 - hexInCov) + secondaryRgb[0] * hexInCov;
        g = g * (1 - hexInCov) + secondaryRgb[1] * hexInCov;
        b = b * (1 - hexInCov) + secondaryRgb[2] * hexInCov;
      }

      // Soft ambient glow behind readiness probe waveform & endpoint
      const dWave = distToPolyline(x, y, wavePts);
      if (dWave < 38) {
        const glow = Math.pow(1 - dWave / 38, 2.4) * 0.32;
        r = r * (1 - glow) + primaryRgb[0] * glow;
        g = g * (1 - glow) + primaryRgb[1] * glow;
        b = b * (1 - glow) + primaryRgb[2] * glow;
      }
      const waveCov = Math.max(0, Math.min(1, (9.5 + aa - dWave) / (2 * aa)));
      if (waveCov > 0) {
        r = r * (1 - waveCov) + primaryRgb[0] * waveCov;
        g = g * (1 - waveCov) + primaryRgb[1] * waveCov;
        b = b * (1 - waveCov) + primaryRgb[2] * waveCov;
      }

      // Live probe beacon dot at right end of waveform
      const dDot = Math.hypot(x - 390, y - 268);
      const dotCov = Math.max(0, Math.min(1, (14 + aa - dDot) / (2 * aa)));
      if (dotCov > 0) {
        r = r * (1 - dotCov) + primaryRgb[0] * dotCov;
        g = g * (1 - dotCov) + primaryRgb[1] * dotCov;
        b = b * (1 - dotCov) + primaryRgb[2] * dotCov;
      }

      // Soft amber glow + Crew Polaris 4-Point North Star (✦)
      const dStarCenter = Math.hypot(x - starCenter[0], y - starCenter[1]);
      if (dStarCenter < 76) {
        const sglow = Math.pow(1 - dStarCenter / 76, 2.6) * 0.42;
        r = r * (1 - sglow) + tertiaryRgb[0] * sglow;
        g = g * (1 - sglow) + tertiaryRgb[1] * sglow;
        b = b * (1 - sglow) + tertiaryRgb[2] * sglow;
      }
      if (dStarCenter < 52) {
        const insideStar = pointInPolygon(x, y, starPoly);
        const edgeDist = distToPolygonEdges(x, y, starPoly);
        const starCov = insideStar
          ? 1
          : Math.max(0, Math.min(1, (aa - edgeDist) / aa));
        if (starCov > 0) {
          r = r * (1 - starCov) + tertiaryRgb[0] * starCov;
          g = g * (1 - starCov) + tertiaryRgb[1] * starCov;
          b = b * (1 - starCov) + tertiaryRgb[2] * starCov;
        }
      }

      // Crisp outer obsidian rim
      if (sqMetric >= 0.94 && sqMetric <= 1 + sqAa) {
        const rim = 0.25;
        r = r * (1 - rim) + 148 * rim;
        g = g * (1 - rim) + 163 * rim;
        b = b * (1 - rim) + 184 * rim;
      }

      const out = (py * size + px) * 4;
      rgba[out] = clampByte(r);
      rgba[out + 1] = clampByte(g);
      rgba[out + 2] = clampByte(b);
      rgba[out + 3] = clampByte(alphaSq * 255);
    }
  }
  return rgba;
}

const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[n] = c >>> 0;
  }
  return tbl;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // 8-bit depth
  ihdr[9] = 6; // RGBA color type
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc(height * (stride + 1));
  for (let y = 0; y < height; y++) {
    const dstRow = y * (stride + 1);
    const srcRow = y * stride;
    raw[dstRow] = 1; // Sub filter
    for (let x = 0; x < stride; x++) {
      const left = x >= 4 ? rgba[srcRow + x - 4] : 0;
      raw[dstRow + 1 + x] = (rgba[srcRow + x] - left) & 0xff;
    }
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', compressed),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function encodeIcoDib(size, rgba) {
  const headerSize = 40;
  const xorSize = size * size * 4;
  const andRowStride = Math.ceil(size / 32) * 4;
  const andSize = andRowStride * size;
  const buf = Buffer.alloc(headerSize + xorSize + andSize);

  buf.writeUInt32LE(headerSize, 0);
  buf.writeInt32LE(size, 4);
  buf.writeInt32LE(size * 2, 8);
  buf.writeUInt16LE(1, 12);
  buf.writeUInt16LE(32, 14);
  buf.writeUInt32LE(0, 16);
  buf.writeUInt32LE(xorSize + andSize, 20);

  let pos = headerSize;
  for (let y = size - 1; y >= 0; y--) {
    for (let x = 0; x < size; x++) {
      const src = (y * size + x) * 4;
      buf[pos++] = rgba[src + 2];
      buf[pos++] = rgba[src + 1];
      buf[pos++] = rgba[src];
      buf[pos++] = rgba[src + 3];
    }
  }

  const andBase = headerSize + xorSize;
  for (let y = size - 1; y >= 0; y--) {
    const maskRow = andBase + (size - 1 - y) * andRowStride;
    for (let x = 0; x < size; x++) {
      if (rgba[(y * size + x) * 4 + 3] < 128) {
        buf[maskRow + (x >> 3)] |= 0x80 >> (x & 7);
      }
    }
  }
  return buf;
}

function encodeIco(frames) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type 1 = ICO (00 00 01 00)
  header.writeUInt16LE(frames.length, 4);

  const entries = [];
  let offset = 6 + frames.length * 16;
  for (const frame of frames) {
    const entry = Buffer.alloc(16);
    entry[0] = frame.size >= 256 ? 0 : frame.size;
    entry[1] = frame.size >= 256 ? 0 : frame.size;
    entry[2] = 0;
    entry[3] = 0;
    entry.writeUInt16LE(1, 4);
    entry.writeUInt16LE(32, 6);
    entry.writeUInt32LE(frame.data.length, 8);
    entry.writeUInt32LE(offset, 12);
    entries.push(entry);
    offset += frame.data.length;
  }

  return Buffer.concat([header, ...entries, ...frames.map((f) => f.data)]);
}

function writeFileAtomic(fullPath, data) {
  const dir = path.dirname(fullPath);
  fs.mkdirSync(dir, { recursive: true });
  try {
    const st = fs.lstatSync(fullPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlink target: ${fullPath}`);
    }
  } catch (err) {
    if (err && err.code !== 'ENOENT') throw err;
  }

  const tmpPath = path.join(
    dir,
    `.${path.basename(fullPath)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
  );
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);
  let fd;
  let created = false;
  try {
    fd = fs.openSync(tmpPath, flags, 0o644);
    created = true;
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      const writtenBytes = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (writtenBytes <= 0) {
        throw new Error(`Short write to temporary asset file: ${tmpPath}`);
      }
      offset += writtenBytes;
    }
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmpPath, fullPath);
    created = false;
  } catch (err) {
    const cleanupErrors = [];
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        if (!closeErr || closeErr.code !== 'EBADF') {
          cleanupErrors.push(closeErr);
          process.stderr.write(
            `[build-assets] warning: failed to close temp fd for ${tmpPath}: ${closeErr && closeErr.message ? closeErr.message : String(closeErr)}\n`
          );
        }
      }
    }
    if (created) {
      try {
        fs.unlinkSync(tmpPath);
      } catch (unlinkErr) {
        if (!unlinkErr || unlinkErr.code !== 'ENOENT') {
          cleanupErrors.push(unlinkErr);
          process.stderr.write(
            `[build-assets] warning: failed to unlink temp file ${tmpPath}: ${unlinkErr && unlinkErr.message ? unlinkErr.message : String(unlinkErr)}\n`
          );
        }
      }
    }
    if (cleanupErrors.length > 0 && err && typeof err === 'object' && Object.isExtensible(err)) {
      err.cleanupError = cleanupErrors.length === 1 ? cleanupErrors[0] : cleanupErrors;
    }
    throw err;
  }
}

function buildAllAssets(rootDir = ROOT) {
  const assetsDir = path.join(rootDir, 'assets');
  const iconsDir = path.join(assetsDir, 'icons');
  fs.mkdirSync(iconsDir, { recursive: true });

  const written = [];
  const writeSvg = (relPath, svg) => {
    const fullPath = path.join(rootDir, relPath);
    writeFileAtomic(fullPath, svg.trim());
    written.push(relPath);
  };
  const writeBin = (relPath, buf) => {
    const fullPath = path.join(rootDir, relPath);
    writeFileAtomic(fullPath, buf);
    written.push(relPath);
  };

  // Logos (5)
  const defaultDarkLogo = renderLogoSvg('dark', 'crew');
  writeSvg('assets/logo.svg', defaultDarkLogo);
  writeSvg('assets/logo-dark.svg', defaultDarkLogo);
  writeSvg('assets/logo-light.svg', renderLogoSvg('light', 'crew'));
  writeSvg('assets/logo-zack-dark.svg', renderLogoSvg('dark', 'zack'));
  writeSvg('assets/logo-zoe-dark.svg', renderLogoSvg('dark', 'zoe'));

  // Badges (5)
  const defaultDarkBadge = renderBadgeSvg('dark', 'crew');
  writeSvg('assets/badge.svg', defaultDarkBadge);
  writeSvg('assets/badge-dark.svg', defaultDarkBadge);
  writeSvg('assets/badge-light.svg', renderBadgeSvg('light', 'crew'));
  writeSvg('assets/badge-zack-dark.svg', renderBadgeSvg('dark', 'zack'));
  writeSvg('assets/badge-zoe-dark.svg', renderBadgeSvg('dark', 'zoe'));

  // Seals (5)
  const defaultDarkSeal = renderSealSvg('dark', 'crew');
  writeSvg('assets/seal.svg', defaultDarkSeal);
  writeSvg('assets/seal-dark.svg', defaultDarkSeal);
  writeSvg('assets/seal-light.svg', renderSealSvg('light', 'crew'));
  writeSvg('assets/seal-zack-dark.svg', renderSealSvg('dark', 'zack'));
  writeSvg('assets/seal-zoe-dark.svg', renderSealSvg('dark', 'zoe'));

  // Vector icons (2)
  writeSvg('assets/icons/icon-zack.svg', renderIconSvg('zack'));
  writeSvg('assets/icons/icon-zoe.svg', renderIconSvg('zoe'));

  // Raster 512x512 RGBA PNGs (3)
  writeBin('assets/icons/icon-512.png', encodePng(512, 512, renderIconRgba(512, 'crew')));
  writeBin('assets/icons/icon-zack-512.png', encodePng(512, 512, renderIconRgba(512, 'zack')));
  writeBin('assets/icons/icon-zoe-512.png', encodePng(512, 512, renderIconRgba(512, 'zoe')));

  // Multi-resolution ICOs (2: assets/favicon.ico + root favicon.ico)
  const icoFrames = [16, 32, 48].map((sz) => ({
    size: sz,
    data: encodeIcoDib(sz, renderIconRgba(sz, 'crew')),
  }));
  icoFrames.push({
    size: 64,
    data: encodePng(64, 64, renderIconRgba(64, 'crew')),
  });
  const icoBuf = encodeIco(icoFrames);
  writeBin('assets/favicon.ico', icoBuf);
  writeBin('favicon.ico', icoBuf);

  return written;
}

if (require.main === module) {
  const files = buildAllAssets(ROOT);
  process.stdout.write(`InfraSmith visual assets built (${files.length} files):\n`);
  for (const f of files) {
    process.stdout.write(`  ✓ ${f}\n`);
  }
}

module.exports = {
  buildAllAssets,
  escapeXml,
  assertSafeXmlComment,
  writeFileAtomic,
  renderLogoSvg,
  renderBadgeSvg,
  renderSealSvg,
  renderIconSvg,
  renderIconRgba,
  encodePng,
  encodeIco,
};
