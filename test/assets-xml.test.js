'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const buildAssets = require('../scripts/build-assets');

const ROOT = path.resolve(__dirname, '..');
const ASSETS_DIR = path.join(ROOT, 'assets');

function collectSvgFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectSvgFiles(abs));
    } else if (entry.isFile() && entry.name.endsWith('.svg')) {
      results.push(abs);
    }
  }
  return results.sort();
}

function isValidXmlCodePoint(cp) {
  return (
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0d ||
    (cp >= 0x20 && cp <= 0xd7ff) ||
    (cp >= 0xe000 && cp <= 0xfffd) ||
    (cp >= 0x10000 && cp <= 0x10ffff)
  );
}

function validateEntityReferences(text, label) {
  for (let idx = 0; idx < text.length; idx++) {
    if (text[idx] !== '&') continue;
    const semi = text.indexOf(';', idx + 1);
    if (semi === -1) {
      throw new Error(`${label}: unescaped "&" at offset ${idx}`);
    }
    const ref = text.slice(idx + 1, semi);
    if (ref === 'amp' || ref === 'lt' || ref === 'gt' || ref === 'quot' || ref === 'apos') {
      idx = semi;
      continue;
    }
    if (/^#[0-9]+$/.test(ref)) {
      const cp = Number.parseInt(ref.slice(1), 10);
      if (!isValidXmlCodePoint(cp)) {
        throw new Error(`${label}: invalid numeric XML entity "&${ref};"`);
      }
      idx = semi;
      continue;
    }
    if (/^#x[0-9a-fA-F]+$/.test(ref)) {
      const cp = Number.parseInt(ref.slice(2), 16);
      if (!isValidXmlCodePoint(cp)) {
        throw new Error(`${label}: invalid hex XML entity "&${ref};"`);
      }
      idx = semi;
      continue;
    }
    throw new Error(`${label}: unescaped "&" or unknown entity "&${ref};"`);
  }
}

function validateXmlCodePoints(xml, label) {
  for (let pos = 0; pos < xml.length; ) {
    const cu = xml.charCodeAt(pos);
    let cp;
    let step = 1;
    if (cu >= 0xd800 && cu <= 0xdbff) {
      const next = pos + 1 < xml.length ? xml.charCodeAt(pos + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = xml.codePointAt(pos);
        step = 2;
      } else {
        cp = cu;
      }
    } else {
      cp = cu;
    }
    if (!isValidXmlCodePoint(cp)) {
      throw new Error(
        `${label}: illegal XML 1.0 character U+${cp.toString(16).toUpperCase().padStart(4, '0')} at offset ${pos}`
      );
    }
    pos += step;
  }
}

/**
 * Pure-Node strict XML 1.0 well-formedness validator for SVG documents.
 */
function assertStrictXmlSvg(xml, label = 'svg') {
  assert.equal(typeof xml, 'string', `${label}: SVG content must be a string`);
  validateXmlCodePoints(xml, label);
  const trimmed = xml.trim();
  assert.ok(trimmed.startsWith('<svg'), `${label}: must start with <svg`);
  assert.ok(trimmed.endsWith('</svg>'), `${label}: must end with </svg>`);

  const nameRe = /^[A-Za-z_][A-Za-z0-9_.:-]*/;
  const wsRe = /^[ \t\r\n]+/;
  const stack = [];
  let rootCount = 0;
  let i = 0;

  while (i < xml.length) {
    if (xml[i] === '<') {
      if (xml.startsWith('<!--', i)) {
        const end = xml.indexOf('-->', i + 4);
        if (end === -1) {
          throw new Error(`${label}: unterminated XML comment at offset ${i}`);
        }
        const body = xml.slice(i + 4, end);
        if (body.includes('--') || body.endsWith('-')) {
          throw new Error(`${label}: invalid "--" or trailing "-" inside XML comment`);
        }
        i = end + 3;
        continue;
      }

      if (xml.startsWith('<![CDATA[', i)) {
        const end = xml.indexOf(']]>', i + 9);
        if (end === -1) {
          throw new Error(`${label}: unterminated CDATA section at offset ${i}`);
        }
        i = end + 3;
        continue;
      }

      if (xml.startsWith('<?', i)) {
        const end = xml.indexOf('?>', i + 2);
        if (end === -1) {
          throw new Error(`${label}: unterminated processing instruction at offset ${i}`);
        }
        const piContent = xml.slice(i + 2, end);
        const targetMatch = nameRe.exec(piContent);
        if (!targetMatch) {
          throw new Error(`${label}: invalid or empty processing instruction target at offset ${i}`);
        }
        const target = targetMatch[0];
        const rest = piContent.slice(target.length);
        if (rest.length > 0 && !wsRe.test(rest)) {
          throw new Error(`${label}: invalid processing instruction target "${target}" at offset ${i}`);
        }
        if (target.toLowerCase() === 'xml') {
          throw new Error(
            `${label}: disallowed XML declaration / reserved PI target "${target}" at offset ${i}`
          );
        }
        i = end + 2;
        continue;
      }

      if (xml.startsWith('</', i)) {
        i += 2;
        const m = nameRe.exec(xml.slice(i));
        if (!m) {
          throw new Error(`${label}: invalid closing tag name at offset ${i}`);
        }
        const closeName = m[0];
        i += closeName.length;
        const ws = wsRe.exec(xml.slice(i));
        if (ws) i += ws[0].length;
        if (xml[i] !== '>') {
          throw new Error(`${label}: expected ">" to close </${closeName}> at offset ${i}`);
        }
        i += 1;
        if (stack.length === 0) {
          throw new Error(`${label}: unexpected closing tag </${closeName}> with empty stack`);
        }
        const expected = stack.pop();
        if (expected !== closeName) {
          throw new Error(`${label}: mismatched closing tag </${closeName}>, expected </${expected}>`);
        }
        continue;
      }

      // Opening or self-closing tag
      i += 1;
      const tagMatch = nameRe.exec(xml.slice(i));
      if (!tagMatch) {
        throw new Error(`${label}: unescaped "<" or invalid start tag name at offset ${i - 1}`);
      }
      const tagName = tagMatch[0];
      i += tagName.length;

      if (stack.length === 0) {
        if (rootCount > 0) {
          throw new Error(`${label}: multiple root elements detected (<${tagName}>)`);
        }
        rootCount += 1;
      }

      const seenAttrs = new Set();
      while (i < xml.length) {
        const ws = wsRe.exec(xml.slice(i));
        const hadWs = Boolean(ws);
        if (ws) i += ws[0].length;

        if (xml.startsWith('/>', i)) {
          i += 2;
          break;
        }
        if (xml[i] === '>') {
          stack.push(tagName);
          i += 1;
          break;
        }

        if (!hadWs) {
          throw new Error(`${label}: missing whitespace before attribute in <${tagName}> at offset ${i}`);
        }

        const attrMatch = nameRe.exec(xml.slice(i));
        if (!attrMatch) {
          throw new Error(`${label}: invalid attribute name in <${tagName}> at offset ${i}`);
        }
        const attrName = attrMatch[0];
        if (seenAttrs.has(attrName)) {
          throw new Error(`${label}: duplicate attribute "${attrName}" on <${tagName}>`);
        }
        seenAttrs.add(attrName);
        i += attrName.length;

        const wsBeforeEq = wsRe.exec(xml.slice(i));
        if (wsBeforeEq) i += wsBeforeEq[0].length;
        if (xml[i] !== '=') {
          throw new Error(`${label}: expected "=" after attribute "${attrName}" on <${tagName}>`);
        }
        i += 1;
        const wsAfterEq = wsRe.exec(xml.slice(i));
        if (wsAfterEq) i += wsAfterEq[0].length;

        const quote = xml[i];
        if (quote !== '"' && quote !== "'") {
          throw new Error(`${label}: unquoted attribute value for "${attrName}" on <${tagName}>`);
        }
        i += 1;
        const valStart = i;
        while (i < xml.length && xml[i] !== quote) {
          if (xml[i] === '<') {
            throw new Error(`${label}: unescaped "<" inside attribute "${attrName}" on <${tagName}>`);
          }
          i += 1;
        }
        if (i >= xml.length) {
          throw new Error(`${label}: unterminated attribute "${attrName}" on <${tagName}>`);
        }
        const attrVal = xml.slice(valStart, i);
        validateEntityReferences(attrVal, `${label} <${tagName} ${attrName}=...>`);
        i += 1;
      }
      continue;
    }

    const nextTag = xml.indexOf('<', i);
    const textEnd = nextTag === -1 ? xml.length : nextTag;
    const text = xml.slice(i, textEnd);
    if (text.includes(']]>')) {
      throw new Error(`${label}: illegal "]]>" in character data`);
    }
    if (stack.length === 0 && text.trim().length > 0) {
      throw new Error(`${label}: character data outside root element`);
    }
    validateEntityReferences(text, `${label} text`);
    i = textEnd;
  }

  if (stack.length !== 0) {
    throw new Error(`${label}: unclosed tag(s): ${stack.join(', ')}`);
  }
  if (rootCount !== 1) {
    throw new Error(`${label}: expected exactly 1 root element, found ${rootCount}`);
  }
}

function hasPython3() {
  const probe = spawnSync('python3', ['--version'], { encoding: 'utf8' });
  return !probe.error && probe.status === 0;
}

function assertPythonElementTreeValid(xml, label) {
  const res = spawnSync(
    'python3',
    ['-c', 'import sys, xml.etree.ElementTree as ET; ET.fromstring(sys.stdin.read())'],
    { input: xml, encoding: 'utf8' }
  );
  assert.equal(
    res.status,
    0,
    `${label}: python3 ElementTree rejected SVG XML: ${(res.stderr || '').trim()}`
  );
}

test('assets-xml: all vendored SVGs (21) under assets/ pass strict Node XML 1.0 validation', () => {
  const svgFiles = collectSvgFiles(ASSETS_DIR);
  assert.equal(svgFiles.length, 21, `Expected 21 SVG files under assets/, found ${svgFiles.length}`);

  for (const abs of svgFiles) {
    const rel = path.relative(ROOT, abs);
    const content = fs.readFileSync(abs, 'utf8');
    assertStrictXmlSvg(content, rel);
  }
});

test('assets-xml: python3 xml.etree.ElementTree cross-check on every SVG under assets/', (t) => {
  if (!hasPython3()) {
    t.skip('python3 not available on PATH');
    return;
  }
  const svgFiles = collectSvgFiles(ASSETS_DIR);
  assert.equal(svgFiles.length, 21);
  for (const abs of svgFiles) {
    const rel = path.relative(ROOT, abs);
    const content = fs.readFileSync(abs, 'utf8');
    assertPythonElementTreeValid(content, rel);
  }
});

test('assets-xml: pure-Node validator rejects malformed XML edge cases', () => {
  assert.throws(() => assertStrictXmlSvg('<svg><text>a & b</text></svg>'), /unescaped "&"/);
  assert.throws(() => assertStrictXmlSvg('<svg><text title="a<b">ok</text></svg>'), /unescaped "<"/);
  assert.throws(() => assertStrictXmlSvg('<svg><text>1 < 2</text></svg>'), /unescaped "<"/);
  assert.throws(() => assertStrictXmlSvg('<svg><!-- bad -- comment --></svg>'), /invalid "--"/);
  assert.throws(() => assertStrictXmlSvg('<svg><!-- trailing dash ---></svg>'), /invalid "--"|trailing "-"/);
  assert.throws(() => assertStrictXmlSvg('<svg><rect x="1" x="2"/></svg>'), /duplicate attribute/);
  assert.throws(() => assertStrictXmlSvg('<svg><g><rect/></svg>'), /mismatched closing tag/);
  assert.throws(() => assertStrictXmlSvg('<svg><g></svg>'), /mismatched closing tag/);
  assert.throws(() => assertStrictXmlSvg('<svg><text>\x00</text></svg>'), /illegal XML 1\.0 character U\+0000/);
  assert.throws(() => assertStrictXmlSvg('<svg><text>\x07</text></svg>'), /illegal XML 1\.0 character U\+0007/);
  assert.throws(() => assertStrictXmlSvg('<svg><text>\uD800</text></svg>'), /illegal XML 1\.0 character U\+D800/);
  assert.throws(() => assertStrictXmlSvg('<svg><text>\uDC00</text></svg>'), /illegal XML 1\.0 character U\+DC00/);
  assert.throws(() => assertStrictXmlSvg('<svg><text>\uFFFE</text></svg>'), /illegal XML 1\.0 character U\+FFFE/);
  assert.throws(() => assertStrictXmlSvg('<svg><text>\uFFFF</text></svg>'), /illegal XML 1\.0 character U\+FFFF/);
  assert.throws(() => assertStrictXmlSvg('<svg><? ?></svg>'), /invalid or empty processing instruction target/);
  assert.throws(() => assertStrictXmlSvg('<svg><?123bad?></svg>'), /invalid or empty processing instruction target/);
  assert.throws(() => assertStrictXmlSvg('<svg><?foo!bar?></svg>'), /invalid processing instruction target/);
  assert.throws(
    () => assertStrictXmlSvg('<svg><?xml version="1.0"?></svg>'),
    /disallowed XML declaration \/ reserved PI target/
  );
  assert.throws(
    () => assertStrictXmlSvg('<svg><?XML version="1.0"?></svg>'),
    /disallowed XML declaration \/ reserved PI target/
  );
  // Valid astral Unicode surrogate pair and valid custom PI must still pass
  assert.doesNotThrow(() => assertStrictXmlSvg('<svg><?custom-pi ok?><text>\uD83D\uDE00</text></svg>'));
});

test('assets-xml: generated logo/badge SVGs include Linux & Windows monospace font fallbacks', () => {
  const expectedFallbacks = ['DejaVu Sans Mono', 'Liberation Mono', 'Consolas', 'Courier New'];
  const svgFiles = collectSvgFiles(ASSETS_DIR).filter((abs) => {
    const base = path.basename(abs);
    return base.startsWith('logo') || base.startsWith('badge');
  });
  assert.equal(svgFiles.length, 10, `Expected 10 logo/badge SVGs, found ${svgFiles.length}`);

  for (const abs of svgFiles) {
    const rel = path.relative(ROOT, abs);
    const content = fs.readFileSync(abs, 'utf8');
    for (const fallback of expectedFallbacks) {
      assert.ok(
        content.includes(fallback),
        `${rel}: missing cross-platform monospace fallback "${fallback}"`
      );
    }
  }
});

test('assets-xml: 512x512 serrated verification seals satisfy dark-identity polarity, transparency & PNG/SVG parity', () => {
  const sealBases = [
    'seal',
    'seal-dark',
    'seal-light',
    'seal-zack',
    'seal-zack-dark',
    'seal-zack-light',
    'seal-zoe',
    'seal-zoe-dark',
    'seal-zoe-light',
  ];

  const pngBytesByBase = new Map();
  const svgTextByBase = new Map();

  for (const base of sealBases) {
    const pngPath = path.join(ASSETS_DIR, `${base}.png`);
    const svgPath = path.join(ASSETS_DIR, `${base}.svg`);
    assert.ok(fs.existsSync(pngPath), `Missing seal PNG: assets/${base}.png`);
    assert.ok(fs.existsSync(svgPath), `Missing seal SVG: assets/${base}.svg`);

    const pngBuf = fs.readFileSync(pngPath);
    const svgText = fs.readFileSync(svgPath, 'utf8');
    pngBytesByBase.set(base, pngBuf);
    svgTextByBase.set(base, svgText);

    // Exact 512x512 RGBA PNG with transparent outer canvas
    const decoded = buildAssets.decodePng(pngBuf);
    assert.equal(decoded.width, 512, `${base}.png width must be 512`);
    assert.equal(decoded.height, 512, `${base}.png height must be 512`);
    for (const [cx, cy] of [
      [0, 0],
      [511, 0],
      [0, 511],
      [511, 511],
    ]) {
      const a = decoded.data[(cy * 512 + cx) * 4 + 3];
      assert.equal(a, 0, `${base}.png corner (${cx},${cy}) must be transparent (alpha=0), got ${a}`);
    }

    // Exact PNG/SVG parity: viewBox="0 0 512 512" width="512" height="512" + byte-identical embedded PNG
    assert.ok(svgText.includes('viewBox="0 0 512 512"'), `${base}.svg must have viewBox="0 0 512 512"`);
    assert.ok(svgText.includes('width="512"'), `${base}.svg must have width="512"`);
    assert.ok(svgText.includes('height="512"'), `${base}.svg must have height="512"`);
    const m = /href="data:image\/png;base64,([A-Za-z0-9+/=]+)"/.exec(svgText);
    assert.ok(m, `${base}.svg must embed lossless PNG via data URI`);
    const embeddedBuf = Buffer.from(m[1], 'base64');
    assert.ok(
      embeddedBuf.equals(pngBuf),
      `${base}.svg embedded PNG must match assets/${base}.png byte-for-byte`
    );
  }

  // Dark-identity polarity contract (InfraSmith default = DARK Zack)
  assert.ok(pngBytesByBase.get('seal').equals(pngBytesByBase.get('seal-dark')));
  assert.ok(pngBytesByBase.get('seal').equals(pngBytesByBase.get('seal-zack')));
  assert.ok(pngBytesByBase.get('seal').equals(pngBytesByBase.get('seal-zack-dark')));
  assert.equal(svgTextByBase.get('seal'), svgTextByBase.get('seal-dark'));
  assert.equal(svgTextByBase.get('seal'), svgTextByBase.get('seal-zack'));
  assert.equal(svgTextByBase.get('seal'), svgTextByBase.get('seal-zack-dark'));

  assert.ok(pngBytesByBase.get('seal-light').equals(pngBytesByBase.get('seal-zack-light')));
  assert.equal(svgTextByBase.get('seal-light'), svgTextByBase.get('seal-zack-light'));
  assert.ok(pngBytesByBase.get('seal-zoe').equals(pngBytesByBase.get('seal-zoe-dark')));
  assert.equal(svgTextByBase.get('seal-zoe'), svgTextByBase.get('seal-zoe-dark'));

  // Dark vs light centerpiece surface polarity check (sample open surface ring at (130, 256))
  const sampleLuma = (buf, x, y) => {
    const img = buildAssets.decodePng(buf);
    const o = (y * 512 + x) * 4;
    return 0.2126 * img.data[o] + 0.7152 * img.data[o + 1] + 0.0722 * img.data[o + 2];
  };
  assert.ok(sampleLuma(pngBytesByBase.get('seal-dark'), 130, 256) < 45, 'dark seal surface must be dark');
  assert.ok(sampleLuma(pngBytesByBase.get('seal-light'), 130, 256) > 200, 'light seal surface must be light');
  assert.ok(sampleLuma(pngBytesByBase.get('seal-zoe-dark'), 130, 256) < 45, 'zoe dark seal surface must be dark');
  assert.ok(sampleLuma(pngBytesByBase.get('seal-zoe-light'), 130, 256) > 200, 'zoe light seal surface must be light');
});

test('assets-xml: escapeXml escapes all 5 XML special characters', () => {
  assert.equal(typeof buildAssets.escapeXml, 'function');
  assert.equal(
    buildAssets.escapeXml(`& < > " '`),
    '&amp; &lt; &gt; &quot; &apos;'
  );
  assert.equal(
    buildAssets.escapeXml(`a&b<c>d"e'f`),
    'a&amp;b&lt;c&gt;d&quot;e&apos;f'
  );
});

test('assets-xml: assertSafeXmlComment accepts safe comments and rejects "--" and trailing "-"', () => {
  assert.equal(typeof buildAssets.assertSafeXmlComment, 'function');
  assert.equal(buildAssets.assertSafeXmlComment('Safe 2 a.m. NOC comment'), 'Safe 2 a.m. NOC comment');
  assert.equal(buildAssets.assertSafeXmlComment('zero-downtime probe'), 'zero-downtime probe');
  assert.throws(() => buildAssets.assertSafeXmlComment('bad -- comment'), /Invalid XML comment/);
  assert.throws(() => buildAssets.assertSafeXmlComment('--'), /Invalid XML comment/);
  assert.throws(() => buildAssets.assertSafeXmlComment('trailing-'), /Invalid XML comment/);
  assert.throws(() => buildAssets.assertSafeXmlComment('-'), /Invalid XML comment/);
});

test('assets-xml: renderLogoSvg, renderSealSvg, renderIconSvg stay well-formed XML under hostile inputs', () => {
  const hostileInputs = [
    `'"<>&`,
    `dark" onclick="alert(1)" x="`,
    `zack--><script>alert(1)</script><!--`,
    `../../etc/passwd'&<>`,
    `LIGHT_UPPER$!`,
    '',
    null,
    undefined,
  ];
  const pythonAvailable = hasPython3();

  for (const hostile of hostileInputs) {
    const logoSvg = buildAssets.renderLogoSvg(hostile, hostile);
    assertStrictXmlSvg(logoSvg, `renderLogoSvg(${JSON.stringify(hostile)})`);
    assert.ok(logoSvg.includes('id="is-logo-dark-crew-bg"'), 'logo idPrefix must be normalized');

    const sealSvg = buildAssets.renderSealSvg(hostile, hostile);
    assertStrictXmlSvg(sealSvg, `renderSealSvg(${JSON.stringify(hostile)})`);
    assert.ok(sealSvg.includes('viewBox="0 0 512 512"'), 'seal must use canonical 512x512 viewBox');
    assert.ok(
      sealSvg.includes('Zero-Downtime Zack 512x512 serrated verification seal (Dark)'),
      'seal aria-label must normalize hostile inputs to dark Zack default'
    );

    const iconSvg = buildAssets.renderIconSvg(hostile);
    assertStrictXmlSvg(iconSvg, `renderIconSvg(${JSON.stringify(hostile)})`);
    assert.ok(iconSvg.includes('id="is-icon-crew-bg"'), 'icon idPrefix must be normalized');

    const badgeSvg = buildAssets.renderBadgeSvg(hostile, hostile);
    assertStrictXmlSvg(badgeSvg, `renderBadgeSvg(${JSON.stringify(hostile)})`);

    if (pythonAvailable) {
      assertPythonElementTreeValid(logoSvg, `python3 renderLogoSvg(${JSON.stringify(hostile)})`);
      assertPythonElementTreeValid(sealSvg, `python3 renderSealSvg(${JSON.stringify(hostile)})`);
      assertPythonElementTreeValid(iconSvg, `python3 renderIconSvg(${JSON.stringify(hostile)})`);
      assertPythonElementTreeValid(badgeSvg, `python3 renderBadgeSvg(${JSON.stringify(hostile)})`);
    }
  }
});

test('assets-xml: writeFileAtomic writes cleanly without leftover temps and refuses symlink targets', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'infrasmith-assets-atomic-'));
  try {
    const target = path.join(tmpDir, 'out.svg');
    buildAssets.writeFileAtomic(target, '<svg></svg>');
    assert.equal(fs.readFileSync(target, 'utf8'), '<svg></svg>');
    assert.deepEqual(fs.readdirSync(tmpDir), ['out.svg']);

    const realTarget = path.join(tmpDir, 'real.txt');
    const linkPath = path.join(tmpDir, 'link.svg');
    fs.writeFileSync(realTarget, 'untouched', 'utf8');
    fs.symlinkSync(realTarget, linkPath);

    assert.throws(
      () => buildAssets.writeFileAtomic(linkPath, '<svg>evil</svg>'),
      /Refusing to overwrite symlink target/
    );
    assert.equal(fs.readFileSync(realTarget, 'utf8'), 'untouched');

    const blockingDir = path.join(tmpDir, 'blocking-dir');
    fs.mkdirSync(blockingDir);
    fs.writeFileSync(path.join(blockingDir, 'keep.txt'), 'occupied', 'utf8');

    assert.throws(() => buildAssets.writeFileAtomic(blockingDir, '<svg>fail</svg>'));
    const leftovers = fs.readdirSync(tmpDir).filter((name) => name.endsWith('.tmp'));
    assert.deepEqual(leftovers, [], 'failed writeFileAtomic must not leave .tmp files behind');
    assert.equal(fs.readFileSync(path.join(blockingDir, 'keep.txt'), 'utf8'), 'occupied');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
