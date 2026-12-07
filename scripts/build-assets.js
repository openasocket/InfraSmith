#!/usr/bin/env node
'use strict';

/**
 * InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe) — Zero-Dependency Visual Asset Generator
 *
 * Pure Node.js (`fs`, `path`, `zlib`, `crypto`) deterministic generator for InfraSmith's authentic
 * Dark-Only 2 a.m. NOC / Grafana Wall visual identity (`#06090D` obsidian slate, `#22C55E`
 * healthy probe green, `#38BDF8` telemetry cyan, `#F59E0B` FinOps amber) paired with Didot
 * `C✦` / `Crew✦` display typography harmony, plus high-contrast light-surface compatibility
 * variants (`*-light.*`) for light documentation canvases.
 *
 * Dark-identity Seal Polarity Contract (512x512 Serrated Tax-Stamp Medallion, 2x supersampled):
 *   - Default: assets/seal.{png,svg}       = DARK (Zero-Downtime Zack)
 *   - Explicit: assets/seal-dark.{png,svg} = DARK, assets/seal-light.{png,svg} = LIGHT
 *   - Twins:   assets/seal-zack{,-dark,-light}.{png,svg}, assets/seal-zoe{,-dark,-light}.{png,svg}
 *
 * Outputs:
 *   - Logos:  assets/logo{,-dark,-light,-zack-dark,-zoe-dark}.svg
 *   - Badges: assets/badge{,-dark,-light,-zack-dark,-zoe-dark}.svg
 *   - Seals:  assets/seal{,-dark,-light,-zack,-zack-dark,-zack-light,-zoe,-zoe-dark,-zoe-light}.{png,svg}
 *   - Icons:  assets/icons/icon-{zack,zoe}.svg (preserves hand-vendored Dec 7 raster icons/favicons unless --force-raster)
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

const HAND_VENDORED_RASTER_ASSETS = new Set([
  'assets/hero-dual.png',
  'assets/hero-dual-dark.png',
  'assets/zack.png',
  'assets/zack-dark.png',
  'assets/zack-sticker.png',
  'assets/zoe.png',
  'assets/zoe-dark.png',
  'assets/zoe-sticker.png',
  'assets/icons/favicon-16x16.png',
  'assets/icons/favicon-32x32.png',
  'assets/icons/favicon-48x48.png',
  'assets/icons/apple-touch-icon.png',
  'assets/icons/icon-192.png',
  'assets/icons/icon-512.png',
  'assets/icons/icon-zack-512.png',
  'assets/icons/icon-zoe-512.png',
  'assets/icons/icon-1024.png',
  'assets/favicon.ico',
  'favicon.ico',
]);

// Canonical 512x512 Serrated Tax-Stamp Medallion palettes (WCAG AA/AAA verified).
// Every bottom ribbon fill maintains >= 5.0:1 contrast with #FFFFFF text & icons.
const SEAL_PALETTES = {
  zack: {
    dark: {
      ground: '#06090D',       // Obsidian Slate 2 a.m. NOC
      surface: '#101824',      // Deep NOC Medallion Backdrop
      ink: '#F8FAFC',          // Crisp Frost Ink (19.07:1 on ground)
      accent: '#22C55E',       // Healthy Probe Green (Primary)
      accent2: '#38BDF8',      // Telemetry Cyan (Secondary)
      ribbonFill: '#15803D',   // Deep Probe Green (5.02:1 WCAG AA w/ #FFF)
      rimOutline: '#F8FAFC',
      rimOutlineAlpha: 0.25,
    },
    light: {
      ground: '#F8FAFC',       // Crisp Architectural Slate Light
      surface: '#E8EFF5',      // Cool Frosted Medallion Backdrop
      ink: '#06090D',          // Deep Obsidian Ink (19.07:1 on ground)
      accent: '#15803D',       // Deep Probe Green (Primary)
      accent2: '#0369A1',      // Deep Telemetry Cyan (Secondary)
      ribbonFill: '#166534',   // Forest Probe Green (7.13:1 WCAG AAA w/ #FFF)
      rimOutline: '#06090D',
      rimOutlineAlpha: 0.25,
    },
  },
  zoe: {
    dark: {
      ground: '#06090D',       // Obsidian Slate 2 a.m. NOC
      surface: '#101824',      // Deep NOC Medallion Backdrop
      ink: '#F8FAFC',          // Crisp Frost Ink (19.07:1 on ground)
      accent: '#38BDF8',       // Telemetry Cyan (Primary)
      accent2: '#F59E0B',      // FinOps Amber (Secondary)
      ribbonFill: '#0369A1',   // Deep Telemetry Cyan (5.93:1 WCAG AA+ w/ #FFF)
      rimOutline: '#F8FAFC',
      rimOutlineAlpha: 0.25,
    },
    light: {
      ground: '#F8FAFC',       // Crisp Architectural Slate Light
      surface: '#E8EFF5',      // Cool Frosted Medallion Backdrop
      ink: '#06090D',          // Deep Obsidian Ink (19.07:1 on ground)
      accent: '#0369A1',       // Deep Telemetry Cyan (Primary)
      accent2: '#B45309',      // Burnished FinOps Amber (Secondary)
      ribbonFill: '#075985',   // Deep Ocean Cyan (7.56:1 WCAG AAA w/ #FFF)
      rimOutline: '#06090D',
      rimOutlineAlpha: 0.25,
    },
  },
};

const SEAL_ALTER_EGOS = {
  zack: {
    codename: 'ZACK',
    display: 'Zero-Downtime Zack',
    stickerRel: 'assets/zack-sticker.png',
    charSize: 314,
    yOffset: 2,
  },
  zoe: {
    codename: 'ZOE',
    display: 'Zero-Downtime Zoe',
    stickerRel: 'assets/zoe-sticker.png',
    charSize: 308,
    yOffset: -2,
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

function normalizeSealParams(surface, persona) {
  const normSurface = surface === 'light' ? 'light' : 'dark';
  const normPersona = persona === 'zoe' ? 'zoe' : 'zack';
  return { surface: normSurface, persona: normPersona };
}

function renderSealSvg(surface, persona, rootDir = ROOT) {
  const { surface: normSurface, persona: normPersona } = normalizeSealParams(surface, persona);
  const meta = SEAL_ALTER_EGOS[normPersona];
  const polarityLabel = normSurface === 'light' ? 'Light' : 'Dark';
  const pngBuf = renderSealPng(normSurface, normPersona, rootDir);
  const uri = `data:image/png;base64,${pngBuf.toString('base64')}`;
  const title = `InfraSmith Verification Seal — ${meta.display} 3-Gate Verified (${polarityLabel})`;
  const aria = `InfraSmith ${meta.display} 512x512 serrated verification seal (${polarityLabel}): IaC-Reproducible, Observable-or-Rollback, FinOps-Capped`;
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512" role="img" aria-label="${escapeXml(aria)}">`,
    `  <title>${escapeXml(title)}</title>`,
    `  <image href="${uri}" x="0" y="0" width="512" height="512"/>`,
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

function decodePng(buf) {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (!Buffer.isBuffer(buf) || buf.length < 33) {
    throw new Error('Invalid PNG buffer');
  }
  for (let i = 0; i < 8; i++) {
    if (buf[i] !== sig[i]) throw new Error('Invalid PNG signature');
  }

  let pos = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idats = [];

  while (pos + 8 <= buf.length) {
    const len = buf.readUInt32BE(pos);
    const type = buf.toString('ascii', pos + 4, pos + 8);
    const data = buf.subarray(pos + 8, pos + 8 + len);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === 'IDAT') {
      idats.push(data);
    } else if (type === 'IEND') {
      break;
    }
    pos += 12 + len;
  }

  if (bitDepth !== 8) {
    throw new Error(`Unsupported PNG bit depth: ${bitDepth}`);
  }
  const channels =
    colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 4 ? 2 : colorType === 0 ? 1 : 0;
  if (!channels) {
    throw new Error(`Unsupported PNG color type: ${colorType}`);
  }

  const raw = zlib.inflateSync(Buffer.concat(idats));
  const stride = width * channels;
  const unpacked = new Uint8Array(width * height * channels);

  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const rowIn = y * (stride + 1) + 1;
    const rowOut = y * stride;
    for (let i = 0; i < stride; i++) {
      const x = raw[rowIn + i];
      const a = i >= channels ? unpacked[rowOut + i - channels] : 0;
      const b = y > 0 ? unpacked[rowOut - stride + i] : 0;
      const c = y > 0 && i >= channels ? unpacked[rowOut - stride + i - channels] : 0;
      let val = x;
      if (filter === 1) val = (x + a) & 0xff;
      else if (filter === 2) val = (x + b) & 0xff;
      else if (filter === 3) val = (x + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        const pr = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
        val = (x + pr) & 0xff;
      }
      unpacked[rowOut + i] = val;
    }
  }

  const rgba = new Uint8Array(width * height * 4);
  for (let i = 0, j = 0; i < width * height; i++) {
    const o = i * 4;
    if (channels === 4) {
      rgba[o] = unpacked[j++];
      rgba[o + 1] = unpacked[j++];
      rgba[o + 2] = unpacked[j++];
      rgba[o + 3] = unpacked[j++];
    } else if (channels === 3) {
      rgba[o] = unpacked[j++];
      rgba[o + 1] = unpacked[j++];
      rgba[o + 2] = unpacked[j++];
      rgba[o + 3] = 255;
    } else if (channels === 2) {
      const v = unpacked[j++];
      rgba[o] = v;
      rgba[o + 1] = v;
      rgba[o + 2] = v;
      rgba[o + 3] = unpacked[j++];
    } else {
      const v = unpacked[j++];
      rgba[o] = v;
      rgba[o + 1] = v;
      rgba[o + 2] = v;
      rgba[o + 3] = 255;
    }
  }
  return { width, height, data: rgba };
}

// ---------------------------------------------------------------------------
// 512x512 Serrated Tax-Stamp Verification Medallion Renderer (2x Supersampled)
// ---------------------------------------------------------------------------

function clampUnit(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function hexToRgba(hex, alpha = 1) {
  const [r, g, b] = hexToRgb(hex);
  return [r, g, b, Math.round(clampUnit(alpha) * 255)];
}

// Smooth technical monospace vector glyphs normalized to [0..1] x [0..1].
// Supports ['L', x1, y1, x2, y2] and ['A', cx, cy, rx, ry, startDeg, endDeg].
const MONO_VECTOR_GLYPHS = {
  A: [
    ['L', 0.12, 0.94, 0.50, 0.06],
    ['L', 0.50, 0.06, 0.88, 0.94],
    ['L', 0.25, 0.66, 0.75, 0.66],
  ],
  B: [
    ['L', 0.18, 0.06, 0.18, 0.94],
    ['L', 0.18, 0.06, 0.56, 0.06],
    ['A', 0.56, 0.27, 0.26, 0.21, -90, 90],
    ['L', 0.56, 0.48, 0.18, 0.48],
    ['L', 0.18, 0.48, 0.58, 0.48],
    ['A', 0.58, 0.71, 0.28, 0.23, -90, 90],
    ['L', 0.58, 0.94, 0.18, 0.94],
  ],
  C: [
    ['A', 0.52, 0.34, 0.35, 0.28, -32, -180],
    ['L', 0.17, 0.34, 0.17, 0.66],
    ['A', 0.52, 0.66, 0.35, 0.28, 180, 32],
  ],
  D: [
    ['L', 0.16, 0.06, 0.16, 0.94],
    ['L', 0.16, 0.06, 0.50, 0.06],
    ['A', 0.50, 0.34, 0.35, 0.28, -90, 0],
    ['L', 0.85, 0.34, 0.85, 0.66],
    ['A', 0.50, 0.66, 0.35, 0.28, 0, 90],
    ['L', 0.50, 0.94, 0.16, 0.94],
  ],
  E: [
    ['L', 0.18, 0.06, 0.18, 0.94],
    ['L', 0.18, 0.06, 0.84, 0.06],
    ['L', 0.18, 0.49, 0.74, 0.49],
    ['L', 0.18, 0.94, 0.84, 0.94],
  ],
  F: [
    ['L', 0.18, 0.94, 0.18, 0.06],
    ['L', 0.18, 0.06, 0.84, 0.06],
    ['L', 0.18, 0.50, 0.74, 0.50],
  ],
  G: [
    ['A', 0.52, 0.34, 0.35, 0.28, -32, -180],
    ['L', 0.17, 0.34, 0.17, 0.66],
    ['A', 0.52, 0.66, 0.35, 0.28, 180, 0],
    ['L', 0.87, 0.66, 0.87, 0.52],
    ['L', 0.54, 0.52, 0.87, 0.52],
  ],
  H: [
    ['L', 0.16, 0.06, 0.16, 0.94],
    ['L', 0.84, 0.06, 0.84, 0.94],
    ['L', 0.16, 0.50, 0.84, 0.50],
  ],
  I: [
    ['L', 0.22, 0.06, 0.78, 0.06],
    ['L', 0.50, 0.06, 0.50, 0.94],
    ['L', 0.22, 0.94, 0.78, 0.94],
  ],
  J: [
    ['L', 0.78, 0.06, 0.78, 0.68],
    ['A', 0.48, 0.68, 0.30, 0.26, 0, 165],
  ],
  K: [
    ['L', 0.18, 0.06, 0.18, 0.94],
    ['L', 0.84, 0.06, 0.20, 0.54],
    ['L', 0.38, 0.41, 0.86, 0.94],
  ],
  L: [
    ['L', 0.20, 0.06, 0.20, 0.94],
    ['L', 0.20, 0.94, 0.84, 0.94],
  ],
  M: [
    ['L', 0.10, 0.94, 0.10, 0.06],
    ['L', 0.10, 0.06, 0.50, 0.60],
    ['L', 0.50, 0.60, 0.90, 0.06],
    ['L', 0.90, 0.06, 0.90, 0.94],
  ],
  N: [
    ['L', 0.16, 0.94, 0.16, 0.06],
    ['L', 0.16, 0.06, 0.84, 0.94],
    ['L', 0.84, 0.94, 0.84, 0.06],
  ],
  O: [
    ['A', 0.50, 0.34, 0.35, 0.28, 180, 360],
    ['L', 0.85, 0.34, 0.85, 0.66],
    ['A', 0.50, 0.66, 0.35, 0.28, 0, 180],
    ['L', 0.15, 0.66, 0.15, 0.34],
  ],
  P: [
    ['L', 0.18, 0.94, 0.18, 0.06],
    ['L', 0.18, 0.06, 0.56, 0.06],
    ['A', 0.56, 0.29, 0.28, 0.23, -90, 90],
    ['L', 0.56, 0.52, 0.18, 0.52],
  ],
  Q: [
    ['A', 0.50, 0.34, 0.35, 0.28, 180, 360],
    ['L', 0.85, 0.34, 0.85, 0.64],
    ['A', 0.50, 0.64, 0.35, 0.28, 0, 180],
    ['L', 0.15, 0.64, 0.15, 0.34],
    ['L', 0.58, 0.72, 0.88, 0.98],
  ],
  R: [
    ['L', 0.18, 0.94, 0.18, 0.06],
    ['L', 0.18, 0.06, 0.56, 0.06],
    ['A', 0.56, 0.29, 0.28, 0.23, -90, 90],
    ['L', 0.56, 0.52, 0.18, 0.52],
    ['L', 0.54, 0.52, 0.84, 0.94],
  ],
  S: [
    ['A', 0.50, 0.27, 0.33, 0.21, -20, -248],
    ['L', 0.38, 0.465, 0.62, 0.535],
    ['A', 0.50, 0.73, 0.34, 0.21, -68, 162],
  ],
  T: [
    ['L', 0.10, 0.06, 0.90, 0.06],
    ['L', 0.50, 0.06, 0.50, 0.94],
  ],
  U: [
    ['L', 0.16, 0.06, 0.16, 0.66],
    ['A', 0.50, 0.66, 0.34, 0.28, 180, 0],
    ['L', 0.84, 0.66, 0.84, 0.06],
  ],
  V: [
    ['L', 0.12, 0.06, 0.50, 0.94],
    ['L', 0.50, 0.94, 0.88, 0.06],
  ],
  W: [
    ['L', 0.08, 0.06, 0.28, 0.94],
    ['L', 0.28, 0.94, 0.50, 0.36],
    ['L', 0.50, 0.36, 0.72, 0.94],
    ['L', 0.72, 0.94, 0.92, 0.06],
  ],
  X: [
    ['L', 0.14, 0.06, 0.86, 0.94],
    ['L', 0.86, 0.06, 0.14, 0.94],
  ],
  Y: [
    ['L', 0.12, 0.06, 0.50, 0.52],
    ['L', 0.88, 0.06, 0.50, 0.52],
    ['L', 0.50, 0.52, 0.50, 0.94],
  ],
  Z: [
    ['L', 0.14, 0.06, 0.86, 0.06],
    ['L', 0.86, 0.06, 0.14, 0.94],
    ['L', 0.14, 0.94, 0.86, 0.94],
  ],
  0: [
    ['A', 0.50, 0.34, 0.34, 0.28, 180, 360],
    ['L', 0.84, 0.34, 0.84, 0.66],
    ['A', 0.50, 0.66, 0.34, 0.28, 0, 180],
    ['L', 0.16, 0.66, 0.16, 0.34],
    ['L', 0.24, 0.76, 0.76, 0.24],
  ],
  1: [
    ['L', 0.24, 0.24, 0.50, 0.06],
    ['L', 0.50, 0.06, 0.50, 0.94],
    ['L', 0.20, 0.94, 0.82, 0.94],
  ],
  2: [
    ['A', 0.50, 0.28, 0.34, 0.22, -165, 25],
    ['L', 0.81, 0.37, 0.15, 0.94],
    ['L', 0.15, 0.94, 0.86, 0.94],
  ],
  3: [
    ['A', 0.49, 0.27, 0.33, 0.21, -152, 90],
    ['L', 0.40, 0.48, 0.49, 0.48],
    ['A', 0.49, 0.71, 0.35, 0.23, -90, 152],
  ],
  4: [
    ['L', 0.72, 0.94, 0.72, 0.06],
    ['L', 0.72, 0.06, 0.14, 0.66],
    ['L', 0.14, 0.66, 0.88, 0.66],
  ],
  5: [
    ['L', 0.82, 0.06, 0.20, 0.06],
    ['L', 0.20, 0.06, 0.20, 0.46],
    ['L', 0.20, 0.46, 0.52, 0.46],
    ['A', 0.52, 0.70, 0.34, 0.24, -90, 155],
  ],
  6: [
    ['A', 0.52, 0.32, 0.34, 0.26, -32, -180],
    ['L', 0.18, 0.32, 0.18, 0.68],
    ['A', 0.51, 0.69, 0.33, 0.25, -180, 180],
  ],
  7: [
    ['L', 0.14, 0.06, 0.86, 0.06],
    ['L', 0.86, 0.06, 0.38, 0.94],
  ],
  8: [
    ['A', 0.50, 0.27, 0.31, 0.21, 0, 360],
    ['A', 0.50, 0.71, 0.34, 0.23, 0, 360],
  ],
  9: [
    ['A', 0.49, 0.31, 0.33, 0.25, 0, 360],
    ['L', 0.82, 0.31, 0.82, 0.68],
    ['A', 0.48, 0.68, 0.34, 0.26, 0, 148],
  ],
  '-': [['L', 0.18, 0.50, 0.82, 0.50]],
  '/': [['L', 0.20, 0.94, 0.80, 0.06]],
};

class SdfCanvas {
  constructor(width, height) {
    this.width = width;
    this.height = height;
    this.data = new Uint8Array(width * height * 4);
  }

  blend(x, y, rgba, cov = 1) {
    if (x < 0 || y < 0 || x >= this.width || y >= this.height) return;
    const sa = (rgba[3] / 255) * cov;
    if (sa <= 0.001) return;
    const idx = (y * this.width + x) * 4;
    if (sa >= 0.999) {
      this.data[idx] = rgba[0];
      this.data[idx + 1] = rgba[1];
      this.data[idx + 2] = rgba[2];
      this.data[idx + 3] = 255;
      return;
    }
    const da = this.data[idx + 3] / 255;
    const outA = sa + da * (1 - sa);
    if (outA <= 0) return;
    this.data[idx] = clampByte((rgba[0] * sa + this.data[idx] * da * (1 - sa)) / outA);
    this.data[idx + 1] = clampByte((rgba[1] * sa + this.data[idx + 1] * da * (1 - sa)) / outA);
    this.data[idx + 2] = clampByte((rgba[2] * sa + this.data[idx + 2] * da * (1 - sa)) / outA);
    this.data[idx + 3] = clampByte(outA * 255);
  }

  // Exact O(1)-per-pixel polar-folded serrated rosette / star SDF (tooth tip at 12 o'clock)
  fillStarRosette(cx, cy, rOuter, rInner, notches, hex, alpha = 1) {
    const col = hexToRgba(hex, alpha);
    const period = (Math.PI * 2) / notches;
    const half = period / 2;
    const ax = rOuter;
    const ay = 0;
    const bx = rInner * Math.cos(half);
    const by = rInner * Math.sin(half);
    const abx = bx - ax;
    const aby = by - ay;
    const abLen2 = abx * abx + aby * aby || 1;

    const x0 = Math.max(0, Math.floor(cx - rOuter - 2));
    const x1 = Math.min(this.width - 1, Math.ceil(cx + rOuter + 2));
    const y0 = Math.max(0, Math.floor(cy - rOuter - 2));
    const y1 = Math.min(this.height - 1, Math.ceil(cy + rOuter + 2));

    for (let py = y0; py <= y1; py++) {
      const dy = py + 0.5 - cy;
      for (let px = x0; px <= x1; px++) {
        const dx = px + 0.5 - cx;
        const r = Math.hypot(dx, dy);
        if (r > rOuter + 1.5) continue;
        if (r < rInner - 1.5) {
          this.blend(px, py, col, 1);
          continue;
        }
        // Rotate by +PI/2 so angle=0 is 12 o'clock (-Y)
        const ang = Math.atan2(dy, dx) + Math.PI / 2;
        const u = ((((ang + half) % period) + period) % period) - half;
        const a = Math.abs(u);
        const lx = r * Math.cos(a);
        const ly = r * Math.sin(a);
        const apx = lx - ax;
        const apy = ly - ay;
        const cross = abx * apy - aby * apx;
        const t = clampUnit((apx * abx + apy * aby) / abLen2);
        const ex = apx - abx * t;
        const ey = apy - aby * t;
        const dist = Math.hypot(ex, ey);
        const signed = cross >= 0 ? -dist : dist;
        if (signed < 0.75) {
          this.blend(px, py, col, clampUnit(0.5 - signed));
        }
      }
    }
  }

  fillCircle(cx, cy, r, hex, alpha = 1) {
    const col = hexToRgba(hex, alpha);
    const x0 = Math.max(0, Math.floor(cx - r - 2));
    const x1 = Math.min(this.width - 1, Math.ceil(cx + r + 2));
    const y0 = Math.max(0, Math.floor(cy - r - 2));
    const y1 = Math.min(this.height - 1, Math.ceil(cy + r + 2));
    for (let py = y0; py <= y1; py++) {
      const dy = py + 0.5 - cy;
      for (let px = x0; px <= x1; px++) {
        const dx = px + 0.5 - cx;
        const d = Math.hypot(dx, dy) - r;
        if (d < 0.75) {
          this.blend(px, py, col, clampUnit(0.5 - d));
        }
      }
    }
  }

  strokeCircle(cx, cy, r, strokeWidth, hex, alpha = 1) {
    const col = hexToRgba(hex, alpha);
    const half = strokeWidth / 2;
    const x0 = Math.max(0, Math.floor(cx - r - half - 2));
    const x1 = Math.min(this.width - 1, Math.ceil(cx + r + half + 2));
    const y0 = Math.max(0, Math.floor(cy - r - half - 2));
    const y1 = Math.min(this.height - 1, Math.ceil(cy + r + half + 2));
    for (let py = y0; py <= y1; py++) {
      const dy = py + 0.5 - cy;
      for (let px = x0; px <= x1; px++) {
        const dx = px + 0.5 - cx;
        const d = Math.abs(Math.hypot(dx, dy) - r) - half;
        if (d < 0.75) {
          this.blend(px, py, col, clampUnit(0.5 - d));
        }
      }
    }
  }

  fillRoundedRect(x, y, w, h, r, hex, alpha = 1) {
    const col = hexToRgba(hex, alpha);
    const rad = Math.min(r, w / 2, h / 2);
    const cx = x + w / 2;
    const cy = y + h / 2;
    const bx = w / 2 - rad;
    const by = h / 2 - rad;
    const x0 = Math.max(0, Math.floor(x - 2));
    const x1 = Math.min(this.width - 1, Math.ceil(x + w + 2));
    const y0 = Math.max(0, Math.floor(y - 2));
    const y1 = Math.min(this.height - 1, Math.ceil(y + h + 2));
    for (let py = y0; py <= y1; py++) {
      const qy = Math.abs(py + 0.5 - cy) - by;
      for (let px = x0; px <= x1; px++) {
        const qx = Math.abs(px + 0.5 - cx) - bx;
        const d = Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - rad;
        if (d < 0.75) {
          this.blend(px, py, col, clampUnit(0.5 - d));
        }
      }
    }
  }

  strokeRoundedRect(x, y, w, h, r, strokeWidth, hex, alpha = 1) {
    const col = hexToRgba(hex, alpha);
    const rad = Math.min(r, w / 2, h / 2);
    const cx = x + w / 2;
    const cy = y + h / 2;
    const bx = w / 2 - rad;
    const by = h / 2 - rad;
    const half = strokeWidth / 2;
    const pad = Math.ceil(half + 2);
    const x0 = Math.max(0, Math.floor(x - pad));
    const x1 = Math.min(this.width - 1, Math.ceil(x + w + pad));
    const y0 = Math.max(0, Math.floor(y - pad));
    const y1 = Math.min(this.height - 1, Math.ceil(y + h + pad));
    for (let py = y0; py <= y1; py++) {
      const qy = Math.abs(py + 0.5 - cy) - by;
      for (let px = x0; px <= x1; px++) {
        const qx = Math.abs(px + 0.5 - cx) - bx;
        const d = Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - rad;
        const edge = Math.abs(d) - half;
        if (edge < 0.75) {
          this.blend(px, py, col, clampUnit(0.5 - edge));
        }
      }
    }
  }

  // Round-capped anti-aliased polyline stroke (supports seamless multi-segment joins)
  strokePolyline(points, thickness, hex, alpha = 1) {
    if (points.length < 2) return;
    const col = hexToRgba(hex, alpha);
    const half = thickness / 2;
    const pad = Math.ceil(half + 2);
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const [px, py] of points) {
      if (px < minX) minX = px;
      if (px > maxX) maxX = px;
      if (py < minY) minY = py;
      if (py > maxY) maxY = py;
    }
    const x0 = Math.max(0, Math.floor(minX - pad));
    const x1 = Math.min(this.width - 1, Math.ceil(maxX + pad));
    const y0 = Math.max(0, Math.floor(minY - pad));
    const y1 = Math.min(this.height - 1, Math.ceil(maxY + pad));

    for (let py = y0; py <= y1; py++) {
      const y = py + 0.5;
      for (let px = x0; px <= x1; px++) {
        const x = px + 0.5;
        let minD = Infinity;
        for (let i = 0; i < points.length - 1; i++) {
          const d = distToSegment(x, y, points[i][0], points[i][1], points[i + 1][0], points[i + 1][1]);
          if (d < minD) minD = d;
        }
        const edge = minD - half;
        if (edge < 0.75) {
          this.blend(px, py, col, clampUnit(0.5 - edge));
        }
      }
    }
  }

  // Premultiplied-alpha area-box portrait blitter with circular clip (alpha-composites over surface)
  blitImageClipped(srcImg, dstX, dstY, dstW, dstH, clipCx, clipCy, clipR) {
    const xStart = Math.max(0, Math.floor(Math.max(dstX, clipCx - clipR - 2)));
    const xEnd = Math.min(this.width - 1, Math.ceil(Math.min(dstX + dstW, clipCx + clipR + 2)) - 1);
    const yStart = Math.max(0, Math.floor(Math.max(dstY, clipCy - clipR - 2)));
    const yEnd = Math.min(this.height - 1, Math.ceil(Math.min(dstY + dstH, clipCy + clipR + 2)) - 1);
    const scaleX = srcImg.width / Math.max(1e-6, dstW);
    const scaleY = srcImg.height / Math.max(1e-6, dstH);

    for (let py = yStart; py <= yEnd; py++) {
      const syA = (py - dstY) * scaleY;
      const syB = (py + 1 - dstY) * scaleY;
      const iy0 = Math.max(0, Math.floor(syA));
      const iy1 = Math.min(srcImg.height - 1, Math.ceil(syB) - 1);
      const dy = py + 0.5 - clipCy;

      for (let px = xStart; px <= xEnd; px++) {
        const dx = px + 0.5 - clipCx;
        const clipD = Math.hypot(dx, dy) - clipR;
        if (clipD >= 0.75) continue;
        const clipCov = clampUnit(0.5 - clipD);

        const sxA = (px - dstX) * scaleX;
        const sxB = (px + 1 - dstX) * scaleX;
        const ix0 = Math.max(0, Math.floor(sxA));
        const ix1 = Math.min(srcImg.width - 1, Math.ceil(sxB) - 1);

        let sumR = 0;
        let sumG = 0;
        let sumB = 0;
        let sumA = 0;
        let totalW = 0;

        for (let iy = iy0; iy <= iy1; iy++) {
          const wy = Math.min(iy + 1, syB) - Math.max(iy, syA);
          if (wy <= 0) continue;
          const rowBase = iy * srcImg.width;
          for (let ix = ix0; ix <= ix1; ix++) {
            const wx = Math.min(ix + 1, sxB) - Math.max(ix, sxA);
            if (wx <= 0) continue;
            const w = wx * wy;
            const si = (rowBase + ix) * 4;
            const a = srcImg.data[si + 3] / 255;
            sumR += srcImg.data[si] * a * w;
            sumG += srcImg.data[si + 1] * a * w;
            sumB += srcImg.data[si + 2] * a * w;
            sumA += a * w;
            totalW += w;
          }
        }

        if (totalW <= 0 || sumA <= 1e-4) continue;
        const avgA = sumA / totalW;
        const r = clampByte(sumR / sumA);
        const g = clampByte(sumG / sumA);
        const b = clampByte(sumB / sumA);
        this.blend(px, py, [r, g, b, clampByte(avgA * 255)], clipCov);
      }
    }
  }

  measureMonoText(text, fontSize, trackingRatio = 0.14) {
    const str = String(text).toUpperCase();
    const charW = fontSize * 0.60;
    const tracking = fontSize * trackingRatio;
    if (str.length === 0) return 0;
    return str.length * charW + (str.length - 1) * tracking;
  }

  // Draws bold smooth-arc monospace text with exact bounding-box horizontal & vertical centering
  drawMonoText(text, x, midY, fontSize, strokeWidth, hex, opts = {}) {
    const str = String(text).toUpperCase();
    const charW = fontSize * 0.60;
    const tracking = fontSize * (opts.trackingRatio !== undefined ? opts.trackingRatio : 0.14);
    const totalW = this.measureMonoText(str, fontSize, opts.trackingRatio !== undefined ? opts.trackingRatio : 0.14);
    const topY = midY - fontSize / 2;
    let cursorX = x;
    if (opts.align === 'center') cursorX = x - totalW / 2;
    else if (opts.align === 'right') cursorX = x - totalW;

    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      if (ch === '·') {
        this.fillCircle(cursorX + charW * 0.5, midY, strokeWidth * 0.72, hex, 1);
      } else if (ch !== ' ') {
        const cmds = MONO_VECTOR_GLYPHS[ch];
        if (cmds) {
          for (const cmd of cmds) {
            if (cmd[0] === 'L') {
              this.strokePolyline(
                [
                  [cursorX + cmd[1] * charW, topY + cmd[2] * fontSize],
                  [cursorX + cmd[3] * charW, topY + cmd[4] * fontSize],
                ],
                strokeWidth,
                hex,
                1
              );
            } else if (cmd[0] === 'A') {
              const [, acx, acy, rx, ry, startDeg, endDeg] = cmd;
              const steps = Math.max(12, Math.ceil(Math.abs(endDeg - startDeg) / 10));
              const pts = [];
              for (let k = 0; k <= steps; k++) {
                const deg = startDeg + ((endDeg - startDeg) * k) / steps;
                const rad = (deg * Math.PI) / 180;
                pts.push([
                  cursorX + (acx + Math.cos(rad) * rx) * charW,
                  topY + (acy + Math.sin(rad) * ry) * fontSize,
                ]);
              }
              this.strokePolyline(pts, strokeWidth, hex, 1);
            }
          }
        }
      }
      cursorX += charW + tracking;
    }
    return totalW;
  }
}

function lanczos3(x) {
  const ax = Math.abs(x);
  if (ax < 1e-8) return 1;
  if (ax >= 3) return 0;
  const px = Math.PI * ax;
  return (Math.sin(px) / px) * (Math.sin(px / 3) / (px / 3));
}

// Separable 2-pass premultiplied-alpha Lanczos-3 downsampler (1024x1024 -> 512x512)
function downsampleLanczos(srcRgba, srcW, srcH, dstW, dstH) {
  const radius = 3;
  const scaleX = srcW / dstW;
  const scaleY = srcH / dstH;
  const supportX = radius * Math.max(1, scaleX);
  const supportY = radius * Math.max(1, scaleY);

  // Horizontal pass -> Float32 premultiplied RGBA (dstW x srcH)
  const tmp = new Float32Array(dstW * srcH * 4);
  const xStartArr = new Int32Array(dstW);
  const xEndArr = new Int32Array(dstW);
  const xWeights = new Array(dstW);
  for (let dx = 0; dx < dstW; dx++) {
    const center = (dx + 0.5) * scaleX - 0.5;
    const left = Math.max(0, Math.ceil(center - supportX));
    const right = Math.min(srcW - 1, Math.floor(center + supportX));
    xStartArr[dx] = left;
    xEndArr[dx] = right;
    const weights = new Float32Array(right - left + 1);
    let wSum = 0;
    for (let sx = left; sx <= right; sx++) {
      const w = lanczos3((sx - center) / Math.max(1, scaleX));
      weights[sx - left] = w;
      wSum += w;
    }
    if (wSum > 0) {
      for (let i = 0; i < weights.length; i++) weights[i] /= wSum;
    }
    xWeights[dx] = weights;
  }

  for (let y = 0; y < srcH; y++) {
    const srcRow = y * srcW;
    const dstRow = y * dstW;
    for (let dx = 0; dx < dstW; dx++) {
      const left = xStartArr[dx];
      const right = xEndArr[dx];
      const weights = xWeights[dx];
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;
      for (let sx = left; sx <= right; sx++) {
        const w = weights[sx - left];
        const si = (srcRow + sx) * 4;
        const sa = srcRgba[si + 3] / 255;
        r += srcRgba[si] * sa * w;
        g += srcRgba[si + 1] * sa * w;
        b += srcRgba[si + 2] * sa * w;
        a += sa * w;
      }
      const di = (dstRow + dx) * 4;
      tmp[di] = r;
      tmp[di + 1] = g;
      tmp[di + 2] = b;
      tmp[di + 3] = a;
    }
  }

  // Vertical pass -> Uint8 RGBA (dstW x dstH)
  const out = new Uint8Array(dstW * dstH * 4);
  for (let dy = 0; dy < dstH; dy++) {
    const center = (dy + 0.5) * scaleY - 0.5;
    const top = Math.max(0, Math.ceil(center - supportY));
    const bot = Math.min(srcH - 1, Math.floor(center + supportY));
    const weights = new Float32Array(bot - top + 1);
    let wSum = 0;
    for (let sy = top; sy <= bot; sy++) {
      const w = lanczos3((sy - center) / Math.max(1, scaleY));
      weights[sy - top] = w;
      wSum += w;
    }
    if (wSum > 0) {
      for (let i = 0; i < weights.length; i++) weights[i] /= wSum;
    }

    const outRow = dy * dstW;
    for (let dx = 0; dx < dstW; dx++) {
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;
      for (let sy = top; sy <= bot; sy++) {
        const w = weights[sy - top];
        const ti = (sy * dstW + dx) * 4;
        r += tmp[ti] * w;
        g += tmp[ti + 1] * w;
        b += tmp[ti + 2] * w;
        a += tmp[ti + 3] * w;
      }
      const oi = (outRow + dx) * 4;
      const clampedA = clampUnit(a);
      if (clampedA <= 1e-4) {
        out[oi] = 0;
        out[oi + 1] = 0;
        out[oi + 2] = 0;
        out[oi + 3] = 0;
      } else {
        out[oi] = clampByte(r / clampedA);
        out[oi + 1] = clampByte(g / clampedA);
        out[oi + 2] = clampByte(b / clampedA);
        out[oi + 3] = clampByte(clampedA * 255);
      }
    }
  }
  return out;
}

const STICKER_CACHE = new Map();
const SEAL_PNG_CACHE = new Map();

function loadStickerPortrait(persona, rootDir = ROOT) {
  const meta = SEAL_ALTER_EGOS[persona] || SEAL_ALTER_EGOS.zack;
  const candidate = path.join(rootDir, meta.stickerRel);
  const resolved = fs.existsSync(candidate) ? candidate : path.join(ROOT, meta.stickerRel);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Missing canonical sticker portrait: ${resolved}`);
  }
  if (!STICKER_CACHE.has(resolved)) {
    STICKER_CACHE.set(resolved, decodePng(fs.readFileSync(resolved)));
  }
  return STICKER_CACHE.get(resolved);
}

function renderSealPng(surface, persona, rootDir = ROOT) {
  const { surface: normSurface, persona: normPersona } = normalizeSealParams(surface, persona);
  const meta = SEAL_ALTER_EGOS[normPersona];
  const stickerCandidate = path.join(rootDir, meta.stickerRel);
  const stickerPath = fs.existsSync(stickerCandidate)
    ? stickerCandidate
    : path.join(ROOT, meta.stickerRel);
  const cacheKey = `${normSurface}:${normPersona}:${stickerPath}`;
  if (SEAL_PNG_CACHE.has(cacheKey)) {
    return SEAL_PNG_CACHE.get(cacheKey);
  }

  const pal = SEAL_PALETTES[normPersona][normSurface];
  const sticker = loadStickerPortrait(normPersona, rootDir);

  // 2x supersampled 1024x1024 -> Lanczos-3 downsample to 512x512, transparent outer canvas
  const S = 2;
  const W = 512 * S;
  const H = 512 * S;
  const cx = 256 * S;
  const cy = 256 * S;
  const canvas = new SdfCanvas(W, H);

  // 1. Outer 36-tooth serrated tax-stamp rosette (rOuter=238, valley=222, toothDepth=16)
  canvas.fillStarRosette(cx, cy, 238 * S, 222 * S, 36, pal.accent, 1);

  // 2. Verification ring band (r=210 ground, r=203 stroke=5 secondary, r=182 stroke=2.5 primary)
  canvas.fillCircle(cx, cy, 210 * S, pal.ground, 1);
  canvas.strokeCircle(cx, cy, 203 * S, 5 * S, pal.accent2, 1);
  canvas.strokeCircle(cx, cy, 182 * S, 2.5 * S, pal.accent, 1);

  // 3. 6 perimeter 4-point stars along open left/right arcs at r=192.5 (i in {0, 1, 5, 6, 7, 11})
  //    2, 3, 4, 8, 9, 10 o'clock — omitted behind top/bottom pills so zero clipping
  for (const i of [0, 1, 5, 6, 7, 11]) {
    const ang = (i * Math.PI * 2) / 12;
    const sx = cx + Math.cos(ang) * (192.5 * S);
    const sy = cy + Math.sin(ang) * (192.5 * S);
    const starCol = i === 0 || i === 6 ? pal.accent2 : pal.accent;
    canvas.fillStarRosette(sx, sy, 8.0 * S, 2.8 * S, 4, starCol, 1);
  }

  // 4. Centerpiece portrait medallion (r=156 surface fill + r=150 clipped alpha-composited sticker)
  canvas.fillCircle(cx, cy, 156 * S, pal.surface, 1);
  const charSize = meta.charSize * S;
  const px = cx - charSize / 2;
  const py = cy - charSize / 2 + meta.yOffset * S;
  canvas.blitImageClipped(sticker, px, py, charSize, charSize, cx, cy, 150 * S);

  // Crisp 4.5px primary-accent outer rim + subtle 1.5px inner hairline
  canvas.strokeCircle(cx, cy, 156 * S, 4.5 * S, pal.accent, 1);
  canvas.strokeCircle(cx, cy, 149 * S, 1.5 * S, pal.rimOutline, pal.rimOutlineAlpha);

  // 5. Top identity pill: x=103..409 (w=306, h=40, rx=20), y=54..94
  const topW = 306 * S;
  const topH = 40 * S;
  const topX = cx - topW / 2;
  const topY = 54 * S;
  canvas.fillRoundedRect(topX, topY, topW, topH, 20 * S, pal.ground, 1);
  canvas.strokeRoundedRect(topX, topY, topW, topH, 20 * S, 3 * S, pal.accent, 1);
  const topLabel = `INFRASMITH · ${meta.codename}`;
  const topFont = 15 * S;
  canvas.drawMonoText(topLabel, cx, topY + topH / 2, topFont, 2.15 * S, pal.ink, {
    align: 'center',
    trackingRatio: 0.16,
  });

  // 6. Bottom verification ribbon pill: x=100..412 (w=312, h=44, rx=22), y=406..450
  const botW = 312 * S;
  const botH = 44 * S;
  const botX = cx - botW / 2;
  const botY = 406 * S;
  canvas.fillRoundedRect(botX, botY, botW, botH, 22 * S, pal.ribbonFill, 1);
  canvas.strokeRoundedRect(botX, botY, botW, botH, 22 * S, 3.5 * S, pal.ground, 1);

  const botLabel = '3-GATE VERIFIED';
  const botFont = 15.5 * S;
  const labelW = canvas.measureMonoText(botLabel, botFont, 0.15);
  const checkW = 14 * S;
  const starW = 14 * S;
  const gap = 11 * S;
  const totalW = checkW + gap + labelW + gap + starW;
  const startX = cx - totalW / 2;
  const midY = botY + botH / 2;

  // Geometric vector checkmark (left) in #FFFFFF
  canvas.strokePolyline(
    [
      [startX + 0.5 * S, midY + 1.0 * S],
      [startX + 4.8 * S, midY + 5.5 * S],
      [startX + 13.2 * S, midY - 5.5 * S],
    ],
    2.8 * S,
    '#FFFFFF',
    1
  );

  // Centered bold uppercase monospace verification label in #FFFFFF
  const textStartX = startX + checkW + gap;
  canvas.drawMonoText(botLabel, textStartX, midY, botFont, 2.25 * S, '#FFFFFF', {
    align: 'left',
    trackingRatio: 0.15,
  });

  // Geometric vector 4-point star (right) in #FFFFFF
  const starCx = textStartX + labelW + gap + starW / 2;
  canvas.fillStarRosette(starCx, midY, 7.2 * S, 2.5 * S, 4, '#FFFFFF', 1);

  const downsampled = downsampleLanczos(canvas.data, W, H, 512, 512);
  const pngBuf = encodePng(512, 512, downsampled);
  SEAL_PNG_CACHE.set(cacheKey, pngBuf);
  return pngBuf;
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

function buildAllAssets(rootDir = ROOT, options = {}) {
  const forceRaster = Boolean(options && options.forceRaster);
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
    if (!forceRaster && HAND_VENDORED_RASTER_ASSETS.has(relPath) && fs.existsSync(fullPath)) {
      return;
    }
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

  // Canonical 512x512 Serrated Tax-Stamp Verification Seals (9 PNGs + 9 exact-parity SVGs)
  // Dark-identity polarity contract:
  //   assets/seal.{png,svg}            = DARK default (Zero-Downtime Zack)
  //   assets/seal-dark.{png,svg}       = DARK (Zero-Downtime Zack)
  //   assets/seal-light.{png,svg}      = LIGHT (Zero-Downtime Zack)
  //   assets/seal-zack.{png,svg}       = DARK default (Zero-Downtime Zack)
  //   assets/seal-zack-dark.{png,svg}  = DARK (Zero-Downtime Zack)
  //   assets/seal-zack-light.{png,svg} = LIGHT (Zero-Downtime Zack)
  //   assets/seal-zoe.{png,svg}        = DARK default (Zero-Downtime Zoe)
  //   assets/seal-zoe-dark.{png,svg}   = DARK (Zero-Downtime Zoe)
  //   assets/seal-zoe-light.{png,svg}  = LIGHT (Zero-Downtime Zoe)
  const zackDarkPng = renderSealPng('dark', 'zack', rootDir);
  const zackLightPng = renderSealPng('light', 'zack', rootDir);
  const zoeDarkPng = renderSealPng('dark', 'zoe', rootDir);
  const zoeLightPng = renderSealPng('light', 'zoe', rootDir);

  const zackDarkSvg = renderSealSvg('dark', 'zack', rootDir);
  const zackLightSvg = renderSealSvg('light', 'zack', rootDir);
  const zoeDarkSvg = renderSealSvg('dark', 'zoe', rootDir);
  const zoeLightSvg = renderSealSvg('light', 'zoe', rootDir);

  const sealOutputs = [
    ['assets/seal', zackDarkPng, zackDarkSvg],
    ['assets/seal-dark', zackDarkPng, zackDarkSvg],
    ['assets/seal-light', zackLightPng, zackLightSvg],
    ['assets/seal-zack', zackDarkPng, zackDarkSvg],
    ['assets/seal-zack-dark', zackDarkPng, zackDarkSvg],
    ['assets/seal-zack-light', zackLightPng, zackLightSvg],
    ['assets/seal-zoe', zoeDarkPng, zoeDarkSvg],
    ['assets/seal-zoe-dark', zoeDarkPng, zoeDarkSvg],
    ['assets/seal-zoe-light', zoeLightPng, zoeLightSvg],
  ];
  for (const [base, pngBuf, svgText] of sealOutputs) {
    writeBin(`${base}.png`, pngBuf);
    writeSvg(`${base}.svg`, svgText);
  }

  // Vector icons (2)
  writeSvg('assets/icons/icon-zack.svg', renderIconSvg('zack'));
  writeSvg('assets/icons/icon-zoe.svg', renderIconSvg('zoe'));

  // Raster 512x512 RGBA PNGs (3; preserves hand-vendored Dec 7 icons unless --force-raster)
  writeBin('assets/icons/icon-512.png', encodePng(512, 512, renderIconRgba(512, 'crew')));
  writeBin('assets/icons/icon-zack-512.png', encodePng(512, 512, renderIconRgba(512, 'zack')));
  writeBin('assets/icons/icon-zoe-512.png', encodePng(512, 512, renderIconRgba(512, 'zoe')));

  // Multi-resolution ICOs (2; preserves hand-vendored Dec 7 favicons unless --force-raster)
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
  const forceRaster = process.argv.includes('--force-raster');
  const files = buildAllAssets(ROOT, { forceRaster });
  process.stdout.write(`InfraSmith visual assets built (${files.length} files):\n`);
  for (const f of files) {
    process.stdout.write(`  ✓ ${f}\n`);
  }
}

module.exports = {
  HAND_VENDORED_RASTER_ASSETS,
  SEAL_PALETTES,
  SEAL_ALTER_EGOS,
  buildAllAssets,
  escapeXml,
  assertSafeXmlComment,
  writeFileAtomic,
  renderLogoSvg,
  renderBadgeSvg,
  renderSealPng,
  renderSealSvg,
  renderIconSvg,
  renderIconRgba,
  decodePng,
  encodePng,
  encodeIco,
};
