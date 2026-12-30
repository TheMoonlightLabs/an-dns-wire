const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

const QTYPES = {
  1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
  16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 43: "DS", 46: "RRSIG",
  48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA"
};

const QTYPE_TO_NUM = Object.fromEntries(Object.entries(QTYPES).map(([k, v]) => [v, Number(k)]));
const QCLASSES = { 1: "IN", 3: "CH", 4: "HS", 255: "ANY" };
const OPCODES = { 0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE" };
const RCODES = {
  0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
  4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 9: "NOTAUTH"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...SECURITY_HEADERS }
  });
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeInput(raw, format = "auto") {
  const trimmed = String(raw || "").trim();
  if (!trimmed) throw new Error("Input packet is empty.");

  let detected = format;
  const hexCandidate = trimmed.replace(/0x/gi, "").replace(/[\s:,-]+/g, "");
  if (detected === "auto") {
    if (/^[0-9a-fA-F]+$/.test(hexCandidate) && hexCandidate.length >= 24 && hexCandidate.length % 2 === 0) {
      detected = "hex";
    } else {
      detected = "base64url";
    }
  }

  if (detected === "hex") {
    if (!/^[0-9a-fA-F]+$/.test(hexCandidate) || hexCandidate.length % 2 !== 0) {
      throw new Error("Invalid hex input: expected an even number of hexadecimal characters.");
    }
    const out = new Uint8Array(hexCandidate.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hexCandidate.slice(i * 2, i * 2 + 2), 16);
    }
    return { bytes: out, format: "hex" };
  }

  const cleanB64 = trimmed.replace(/^.*dns=/i, "").replace(/[\s]+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = cleanB64.length % 4 === 0 ? "" : "=".repeat(4 - (cleanB64.length % 4));
  let bin;
  try {
    bin = atob(cleanB64 + pad);
  } catch {
    throw new Error("Invalid base64url input.");
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return { bytes: out, format: "base64url" };
}

function parseName(bytes, startOffset) {
  const labels = [];
  let pos = startOffset;
  let nextOffset = startOffset;
  let jumped = false;
  let jumps = 0;
  const pointers = [];

  while (pos < bytes.length) {
    const len = bytes[pos];
    if (len === 0) {
      if (!jumped) nextOffset = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= bytes.length) throw new Error("Truncated compression pointer at byte " + pos);
      const ptr = ((len & 0x3f) << 8) | bytes[pos + 1];
      if (ptr >= bytes.length) throw new Error("Out-of-bounds compression pointer -> " + ptr);
      if (!jumped) {
        nextOffset = pos + 2;
        jumped = true;
      }
      pointers.push({ at: pos, target: ptr });
      pos = ptr;
      jumps++;
      if (jumps > 16) throw new Error("Compression pointer loop detected.");
      continue;
    }
    if ((len & 0xc0) !== 0) {
      throw new Error("Invalid label length bits at byte " + pos);
    }
    if (pos + 1 + len > bytes.length) {
      throw new Error("Truncated label at byte " + pos);
    }
    let label = "";
    for (let i = 0; i < len; i++) label += String.fromCharCode(bytes[pos + 1 + i]);
    labels.push(label);
    pos += 1 + len;
    if (!jumped) nextOffset = pos;
  }

  return {
    name: labels.length ? labels.join(".") : ".",
    nextOffset,
    pointers
  };
}

function parseRdata(bytes, offset, rdlength, type, rrClass) {
  const end = offset + rdlength;
  if (end > bytes.length) throw new Error("Truncated RDATA at byte " + offset);

  if (type === 1 && rdlength === 4) {
    return bytes[offset] + "." + bytes[offset + 1] + "." + bytes[offset + 2] + "." + bytes[offset + 3];
  }
  if (type === 28 && rdlength === 16) {
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((bytes[offset + i] << 8) | bytes[offset + i + 1]).toString(16));
    }
    return groups.join(":");
  }
  if (type === 2 || type === 5 || type === 12) {
    return parseName(bytes, offset).name;
  }
  if (type === 15 && rdlength >= 3) {
    const pref = (bytes[offset] << 8) | bytes[offset + 1];
    const exch = parseName(bytes, offset + 2).name;
    return pref + " " + exch;
  }
  if (type === 16) {
    const parts = [];
    let p = offset;
    while (p < end) {
      const slen = bytes[p++];
      if (p + slen > end) break;
      let s = "";
      for (let i = 0; i < slen; i++) s += String.fromCharCode(bytes[p + i]);
      parts.push(s);
      p += slen;
    }
    return parts.map((s) => "\"" + s + "\"").join(" ");
  }
  if (type === 6) {
    const m = parseName(bytes, offset);
    const r = parseName(bytes, m.nextOffset);
    const p = r.nextOffset;
    if (p + 20 <= end) {
      const view = new DataView(bytes.buffer, bytes.byteOffset + p, 20);
      return m.name + " " + r.name + " (serial=" + view.getUint32(0) + " refresh=" + view.getUint32(4) + " retry=" + view.getUint32(8) + " expire=" + view.getUint32(12) + " min=" + view.getUint32(16) + ")";
    }
    return m.name + " " + r.name;
  }
  if (type === 33 && rdlength >= 7) {
    const prio = (bytes[offset] << 8) | bytes[offset + 1];
    const weight = (bytes[offset + 2] << 8) | bytes[offset + 3];
    const port = (bytes[offset + 4] << 8) | bytes[offset + 5];
    const target = parseName(bytes, offset + 6).name;
    return prio + " " + weight + " " + port + " " + target;
  }
  if (type === 41) {
    return "EDNS0 UDP=" + rrClass + ", RDLENGTH=" + rdlength;
  }
  return "0x" + toHex(bytes.slice(offset, end));
}

function parseDnsPacket(bytes) {
  if (bytes.length < 12) {
    throw new Error("DNS packet too short (" + bytes.length + " bytes; minimum header is 12 bytes).");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const id = view.getUint16(0);
  const flags = view.getUint16(2);
  const qdcount = view.getUint16(4);
  const ancount = view.getUint16(6);
  const nscount = view.getUint16(8);
  const arcount = view.getUint16(10);

  const header = {
    id: "0x" + id.toString(16).padStart(4, "0"),
    flagsHex: "0x" + flags.toString(16).padStart(4, "0"),
    qr: (flags >> 15) & 1 ? "RESPONSE" : "QUERY",
    opcode: OPCODES[(flags >> 11) & 0xf] || String((flags >> 11) & 0xf),
    aa: Boolean((flags >> 10) & 1),
    tc: Boolean((flags >> 9) & 1),
    rd: Boolean((flags >> 8) & 1),
    ra: Boolean((flags >> 7) & 1),
    ad: Boolean((flags >> 5) & 1),
    cd: Boolean((flags >> 4) & 1),
    rcode: RCODES[flags & 0xf] || String(flags & 0xf),
    counts: { qdcount, ancount, nscount, arcount }
  };

  let offset = 12;
  const questions = [];
  const allPointers = [];

  for (let i = 0; i < qdcount; i++) {
    const n = parseName(bytes, offset);
    offset = n.nextOffset;
    if (offset + 4 > bytes.length) throw new Error("Truncated question section.");
    const qtype = view.getUint16(offset);
    const qclass = view.getUint16(offset + 2);
    offset += 4;
    allPointers.push(...n.pointers);
    questions.push({
      name: n.name,
      type: QTYPES[qtype] || ("TYPE" + qtype),
      typeCode: qtype,
      class: QCLASSES[qclass] || ("CLASS" + qclass)
    });
  }

  function readSection(count) {
    const list = [];
    for (let i = 0; i < count; i++) {
      const n = parseName(bytes, offset);
      offset = n.nextOffset;
      if (offset + 10 > bytes.length) throw new Error("Truncated resource record header.");
      const type = view.getUint16(offset);
      const rrClass = view.getUint16(offset + 2);
      const ttl = view.getUint32(offset + 4);
      const rdlength = view.getUint16(offset + 8);
      offset += 10;
      const data = parseRdata(bytes, offset, rdlength, type, rrClass);
      offset += rdlength;
      allPointers.push(...n.pointers);
      list.push({
        name: n.name,
        type: QTYPES[type] || ("TYPE" + type),
        typeCode: type,
        class: type === 41 ? ("UDP:" + rrClass) : (QCLASSES[rrClass] || ("CLASS" + rrClass)),
        ttl: type === 41 ? ("DO=" + Boolean(ttl & 0x8000)) : ttl,
        rdlength,
        data
      });
    }
    return list;
  }

  const answers = readSection(ancount);
  const authority = readSection(nscount);
  const additional = readSection(arcount);
  const b64 = toBase64Url(bytes);

  return {
    byteLength: bytes.length,
    parsedBytes: offset,
    trailingBytes: Math.max(0, bytes.length - offset),
    hex: toHex(bytes),
    base64url: b64,
    dohUrl: "https://cloudflare-dns.com/dns-query?dns=" + b64,
    header,
    questions,
    answers,
    authority,
    additional,
    compressionPointers: allPointers
  };
}

function buildDnsQuery({ name = "example.com", qtype = "A", id, rd = true, edns0 = true, dnssec = false }) {
  const cleanName = String(name || "").trim().replace(/\.$/, "");
  if (!cleanName || cleanName.length > 253) {
    throw new Error("Domain name must be between 1 and 253 characters.");
  }
  const labels = cleanName.split(".");
  for (const label of labels) {
    if (!label.length || label.length > 63 || !/^[a-zA-Z0-9_-]+$/.test(label)) {
      throw new Error("Invalid DNS label: \"" + label + "\"");
    }
  }
  const typeNum = typeof qtype === "number" ? qtype : (QTYPE_TO_NUM[String(qtype).toUpperCase()] || 1);
  const txId = Number.isInteger(id) ? (id & 0xffff) : 0x1a2b;
  const flags = rd ? 0x0100 : 0x0000;

  const out = [];
  const push16 = (v) => out.push((v >> 8) & 0xff, v & 0xff);

  push16(txId);
  push16(flags);
  push16(1);
  push16(0);
  push16(0);
  push16(edns0 ? 1 : 0);

  for (const label of labels) {
    out.push(label.length);
    for (let i = 0; i < label.length; i++) out.push(label.charCodeAt(i));
  }
  out.push(0);
  push16(typeNum);
  push16(1);

  if (edns0) {
    out.push(0);
    push16(41);
    push16(1232);
    push16(0);
    push16(dnssec ? 0x8000 : 0x0000);
    push16(0);
  }

  const bytes = new Uint8Array(out);
  return parseDnsPacket(bytes);
}

const HTML = [
  "<!doctype html>",
  "<html lang=\"en\" data-theme=\"dark\">",
  "<head>",
  "<meta charset=\"utf-8\">",
  "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
  "<title>DNS Wire-Format &amp; DoH Packet Inspector</title>",
  "<style>",
  ":root { --bg:#0b1020; --panel:#12192e; --panel-2:#18223d; --border:#263356; --text:#e6edf7; --muted:#93a4c3; --accent:#38bdf8; --accent-2:#22c55e; --danger:#f87171; --code-bg:#090e1a; }",
  "[data-theme=\"light\"] { --bg:#f4f7fb; --panel:#ffffff; --panel-2:#eef3fa; --border:#d5dfee; --text:#0f172a; --muted:#475569; --accent:#0284c7; --accent-2:#16a34a; --danger:#dc2626; --code-bg:#f1f5f9; }",
  "* { box-sizing:border-box; }",
  "html, body { margin:0; padding:0; max-width:100%; overflow-x:hidden; background:var(--bg); color:var(--text); font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; line-height:1.45; }",
  ".wrap { width:100%; max-width:1040px; margin:0 auto; padding:16px; }",
  "header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; margin-bottom:18px; border-bottom:1px solid var(--border); padding-bottom:14px; }",
  ".brand h1 { margin:0; font-size:1.25rem; letter-spacing:-0.01em; }",
  ".brand p { margin:4px 0 0; color:var(--muted); font-size:0.88rem; }",
  ".btn { appearance:none; border:1px solid var(--border); background:var(--panel-2); color:var(--text); padding:8px 12px; border-radius:8px; font-size:0.86rem; font-weight:600; cursor:pointer; }",
  ".btn:hover { opacity:0.9; }",
  ".btn.primary { background:var(--accent); color:#06131f; border-color:transparent; }",
  ".tabs { display:flex; gap:8px; margin-bottom:16px; flex-wrap:wrap; }",
  ".tab { padding:8px 14px; border-radius:8px; border:1px solid var(--border); background:var(--panel); color:var(--muted); cursor:pointer; font-weight:600; font-size:0.88rem; }",
  ".tab.active { background:var(--accent); color:#06131f; border-color:transparent; }",
  ".card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px; margin-bottom:14px; max-width:100%; }",
  ".card h2 { margin:0 0 10px; font-size:0.98rem; }",
  "label { display:block; font-size:0.82rem; color:var(--muted); margin-bottom:6px; font-weight:600; }",
  "textarea, input[type=\"text\"], input[type=\"number\"], select { width:100%; max-width:100%; background:var(--code-bg); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.84rem; }",
  "textarea { min-height:92px; resize:vertical; }",
  ".row { display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:10px; margin-bottom:10px; }",
  ".presets { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; }",
  ".chip { border:1px solid var(--border); background:var(--panel-2); color:var(--text); border-radius:999px; padding:4px 10px; font-size:0.78rem; cursor:pointer; }",
  ".actions { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-top:10px; }",
  ".checks { display:flex; flex-wrap:wrap; gap:14px; margin:8px 0; font-size:0.85rem; }",
  ".checks label { display:inline-flex; align-items:center; gap:6px; margin:0; color:var(--text); cursor:pointer; }",
  ".err { color:var(--danger); font-size:0.86rem; margin-top:8px; font-weight:600; }",
  ".kv-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:8px; margin-bottom:12px; }",
  ".kv { background:var(--code-bg); border:1px solid var(--border); border-radius:8px; padding:8px 10px; min-width:0; }",
  ".kv .k { font-size:0.72rem; color:var(--muted); text-transform:uppercase; }",
  ".kv .v { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.88rem; word-break:break-word; }",
  ".flags { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:12px; }",
  ".flag { font-family:ui-monospace,monospace; font-size:0.76rem; padding:3px 8px; border-radius:6px; border:1px solid var(--border); background:var(--code-bg); color:var(--muted); }",
  ".flag.on { border-color:var(--accent-2); color:var(--accent-2); }",
  ".table-wrap { width:100%; overflow-x:auto; border:1px solid var(--border); border-radius:8px; margin-bottom:10px; }",
  "table { width:100%; border-collapse:collapse; font-size:0.82rem; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }",
  "th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); word-break:break-word; }",
  "th { background:var(--panel-2); color:var(--muted); font-family:ui-sans-serif,system-ui,sans-serif; font-size:0.75rem; text-transform:uppercase; }",
  "pre.code { margin:0; padding:10px; background:var(--code-bg); border:1px solid var(--border); border-radius:8px; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.78rem; white-space:pre-wrap; word-break:break-all; }",
  ".hidden { display:none; }",
  "footer { margin-top:18px; color:var(--muted); font-size:0.78rem; text-align:center; }",
  "</style>",
  "</head>",
  "<body>",
  "<div class=\"wrap\">",
  "  <header>",
  "    <div class=\"brand\">",
  "      <h1>DNS Wire-Format &amp; DoH Packet Inspector</h1>",
  "      <p>Decode RFC 1035 / RFC 8484 DNS packets (hex or base64url) &amp; craft DoH queries at the edge.</p>",
  "    </div>",
  "    <button id=\"themeBtn\" class=\"btn\" type=\"button\">Light Mode</button>",
  "  </header>",
  "  <div class=\"tabs\">",
  "    <button class=\"tab active\" data-tab=\"decode\" type=\"button\">Decode Packet</button>",
  "    <button class=\"tab\" data-tab=\"encode\" type=\"button\">Build Query</button>",
  "  </div>",
  "  <section id=\"panel-decode\" class=\"card\">",
  "    <h2>Inspect DNS Wire-Format Packet</h2>",
  "    <div class=\"presets\">",
  "      <button class=\"chip\" data-preset=\"query\" type=\"button\">Sample: example.com A Query (Base64URL)</button>",
  "      <button class=\"chip\" data-preset=\"response\" type=\"button\">Sample: example.com A Response (Hex w/ Compression)</button>",
  "      <button class=\"chip\" data-preset=\"edns\" type=\"button\">Sample: cloudflare.com HTTPS + EDNS0</button>",
  "    </div>",
  "    <label for=\"pktInput\">Hex, Base64URL, or full DoH URL (?dns=...)</label>",
  "    <textarea id=\"pktInput\" spellcheck=\"false\" placeholder=\"Paste hex or base64url DNS packet...\"></textarea>",
  "    <div class=\"actions\">",
  "      <select id=\"fmtSelect\" style=\"width:auto\">",
  "        <option value=\"auto\">Auto-detect</option>",
  "        <option value=\"hex\">Hex</option>",
  "        <option value=\"base64url\">Base64URL</option>",
  "      </select>",
  "      <button id=\"decodeBtn\" class=\"btn primary\" type=\"button\">Decode Packet</button>",
  "    </div>",
  "    <div id=\"decodeErr\" class=\"err\"></div>",
  "  </section>",
  "  <section id=\"panel-encode\" class=\"card hidden\">",
  "    <h2>Build DNS Wire-Format Query</h2>",
  "    <div class=\"row\">",
  "      <div><label for=\"qName\">Domain Name</label><input id=\"qName\" type=\"text\" value=\"example.com\"></div>",
  "      <div><label for=\"qType\">Record Type</label><select id=\"qType\"><option>A</option><option>AAAA</option><option>CNAME</option><option>MX</option><option>TXT</option><option>NS</option><option>SOA</option><option>SRV</option><option>HTTPS</option><option>CAA</option></select></div>",
  "      <div><label for=\"qId\">Transaction ID (0-65535)</label><input id=\"qId\" type=\"number\" min=\"0\" max=\"65535\" value=\"6699\"></div>",
  "    </div>",
  "    <div class=\"checks\">",
  "      <label><input id=\"qRd\" type=\"checkbox\" checked> Recursion Desired (RD)</label>",
  "      <label><input id=\"qEdns\" type=\"checkbox\" checked> EDNS0 OPT (UDP 1232)</label>",
  "      <label><input id=\"qDnssec\" type=\"checkbox\"> DNSSEC OK (DO)</label>",
  "    </div>",
  "    <div class=\"actions\">",
  "      <button id=\"encodeBtn\" class=\"btn primary\" type=\"button\">Build &amp; Inspect</button>",
  "    </div>",
  "    <div id=\"encodeErr\" class=\"err\"></div>",
  "  </section>",
  "  <section id=\"results\" class=\"card hidden\">",
  "    <h2>Decoded Packet Breakdown</h2>",
  "    <div id=\"summary\"></div>",
  "  </section>",
  "  <footer>RFC 1035 / RFC 6891 / RFC 8484 &middot; Zero-dependency Cloudflare Worker &middot; API: <code>POST /api/decode</code>, <code>POST /api/encode</code>, <code>GET /health</code></footer>",
  "</div>",
  "<script>",
  "(function(){",
  "  var PRESETS = {",
  "    query: 'q80BAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB',",
  "    response: '1a2b81800001000100000000076578616d706c6503636f6d0000010001c00c0001000100000e1000045db8d822',",
  "    edns: '1a2b010000010000000000010a636c6f7564666c61726503636f6d000041000100002904d0000080000000'",
  "  };",
  "  function esc(s){ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;'); }",
  "  var themeBtn = document.getElementById('themeBtn');",
  "  themeBtn.addEventListener('click', function(){",
  "    var root = document.documentElement;",
  "    var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';",
  "    root.setAttribute('data-theme', next);",
  "    themeBtn.textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';",
  "  });",
  "  var tabs = document.querySelectorAll('.tab');",
  "  tabs.forEach(function(btn){",
  "    btn.addEventListener('click', function(){",
  "      tabs.forEach(function(t){ t.classList.remove('active'); });",
  "      btn.classList.add('active');",
  "      var tab = btn.getAttribute('data-tab');",
  "      document.getElementById('panel-decode').classList.toggle('hidden', tab !== 'decode');",
  "      document.getElementById('panel-encode').classList.toggle('hidden', tab !== 'encode');",
  "    });",
  "  });",
  "  document.querySelectorAll('.chip').forEach(function(chip){",
  "    chip.addEventListener('click', function(){",
  "      document.getElementById('pktInput').value = PRESETS[chip.getAttribute('data-preset')] || '';",
  "      runDecode();",
  "    });",
  "  });",
  "  function renderTable(title, cols, rows){",
  "    if (!rows || !rows.length) return '';",
  "    var th = cols.map(function(c){ return '<th>' + esc(c) + '</th>'; }).join('');",
  "    var tr = rows.map(function(r){ return '<tr>' + cols.map(function(c){ return '<td>' + esc(r[c] !== undefined ? r[c] : '') + '</td>'; }).join('') + '</tr>'; }).join('');",
  "    return '<h2 style=\"margin-top:12px\">' + esc(title) + ' (' + rows.length + ')</h2><div class=\"table-wrap\"><table><thead><tr>' + th + '</tr></thead><tbody>' + tr + '</tbody></table></div>';",
  "  }",
  "  function renderPacket(d){",
  "    var h = d.header;",
  "    var flags = ['aa','tc','rd','ra','ad','cd'].map(function(f){ return '<span class=\"flag ' + (h[f] ? 'on' : '') + '\">' + f.toUpperCase() + ':' + (h[f] ? '1' : '0') + '</span>'; }).join('');",
  "    var ptrs = d.compressionPointers && d.compressionPointers.length ? d.compressionPointers.map(function(p){ return '@' + p.at + '->' + p.target; }).join(', ') : 'None';",
  "    var html = '';",
  "    html += '<div class=\"kv-grid\">';",
  "    html += '<div class=\"kv\"><div class=\"k\">TX ID</div><div class=\"v\">' + esc(h.id) + '</div></div>';",
  "    html += '<div class=\"kv\"><div class=\"k\">Type</div><div class=\"v\">' + esc(h.qr) + '</div></div>';",
  "    html += '<div class=\"kv\"><div class=\"k\">Opcode</div><div class=\"v\">' + esc(h.opcode) + '</div></div>';",
  "    html += '<div class=\"kv\"><div class=\"k\">RCODE</div><div class=\"v\">' + esc(h.rcode) + '</div></div>';",
  "    html += '<div class=\"kv\"><div class=\"k\">Bytes</div><div class=\"v\">' + esc(d.byteLength) + '</div></div>';",
  "    html += '<div class=\"kv\"><div class=\"k\">Pointers</div><div class=\"v\">' + esc(ptrs) + '</div></div>';",
  "    html += '</div>';",
  "    html += '<div class=\"flags\"><span class=\"flag on\">FLAGS ' + esc(h.flagsHex) + '</span>' + flags + '</div>';",
  "    html += renderTable('Questions', ['name','type','class'], d.questions);",
  "    html += renderTable('Answers', ['name','type','class','ttl','data'], d.answers);",
  "    html += renderTable('Authority', ['name','type','class','ttl','data'], d.authority);",
  "    html += renderTable('Additional', ['name','type','class','ttl','data'], d.additional);",
  "    html += '<h2 style=\"margin-top:12px\">Wire Representations</h2>';",
  "    html += '<label>Hex</label><pre class=\"code\">' + esc(d.hex) + '</pre>';",
  "    html += '<label style=\"margin-top:8px\">Base64URL (RFC 8484)</label><pre class=\"code\">' + esc(d.base64url) + '</pre>';",
  "    html += '<label style=\"margin-top:8px\">DoH GET URL</label><pre class=\"code\">' + esc(d.dohUrl) + '</pre>';",
  "    document.getElementById('summary').innerHTML = html;",
  "    document.getElementById('results').classList.remove('hidden');",
  "  }",
  "  async function runDecode(){",
  "    var errEl = document.getElementById('decodeErr');",
  "    errEl.textContent = '';",
  "    try {",
  "      var res = await fetch('/api/decode', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ input:document.getElementById('pktInput').value, format:document.getElementById('fmtSelect').value }) });",
  "      var data = await res.json();",
  "      if (!res.ok) throw new Error(data.error || 'Decode failed');",
  "      renderPacket(data);",
  "    } catch (e) { errEl.textContent = e.message; }",
  "  }",
  "  async function runEncode(){",
  "    var errEl = document.getElementById('encodeErr');",
  "    errEl.textContent = '';",
  "    try {",
  "      var payload = { name:document.getElementById('qName').value, qtype:document.getElementById('qType').value, id:parseInt(document.getElementById('qId').value, 10) || 6699, rd:document.getElementById('qRd').checked, edns0:document.getElementById('qEdns').checked, dnssec:document.getElementById('qDnssec').checked };",
  "      var res = await fetch('/api/encode', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload) });",
  "      var data = await res.json();",
  "      if (!res.ok) throw new Error(data.error || 'Encode failed');",
  "      renderPacket(data);",
  "    } catch (e) { errEl.textContent = e.message; }",
  "  }",
  "  document.getElementById('decodeBtn').addEventListener('click', runDecode);",
  "  document.getElementById('encodeBtn').addEventListener('click', runEncode);",
  "  document.getElementById('pktInput').value = PRESETS.response;",
  "  runDecode();",
  "})();",
  "</script>",
  "</body>",
  "</html>"
].join("\n");

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "GET" && pathname === "/") {
      return new Response(HTML, {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", ...SECURITY_HEADERS }
      });
    }

    if (request.method === "GET" && pathname === "/health") {
      return jsonResponse({ ok: true }, 200);
    }

    if (request.method === "POST" && pathname === "/api/decode") {
      try {
        const body = await request.json();
        const { bytes, format } = decodeInput(body.input, body.format || "auto");
        const parsed = parseDnsPacket(bytes);
        return jsonResponse({ ok: true, detectedFormat: format, ...parsed }, 200);
      } catch (err) {
        return jsonResponse({ ok: false, error: err.message || "Failed to decode DNS packet." }, 400);
      }
    }

    if (request.method === "POST" && pathname === "/api/encode") {
      try {
        const body = await request.json();
        const built = buildDnsQuery(body || {});
        return jsonResponse({ ok: true, ...built }, 200);
      } catch (err) {
        return jsonResponse({ ok: false, error: err.message || "Failed to build DNS query." }, 400);
      }
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  }
};