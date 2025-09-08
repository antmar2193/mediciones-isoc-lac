const http = require('http');
const dns = require('dns').promises;
dns.setServers(['8.8.8.8', '8.8.4.4']);
const net = require('net');
const https = require('https');

const ALGO_MAP = {
  1: 'RSA/MD5',
  2: 'Diffie-Hellman',
  3: 'DSA/SHA1',
  5: 'RSA/SHA-1',
  6: 'DSA-NSEC3-SHA1',
  7: 'RSASHA1-NSEC3-SHA1',
  8: 'RSA/SHA-256',
  10: 'RSA/SHA-512',
  13: 'ECDSA/P256/SHA-256',
  14: 'ECDSA/P384/SHA-384',
  15: 'Ed25519',
  16: 'Ed448'
};

function sendJSON(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    // In production, restrict this to your frontend's origin instead of '*'
    'Access-Control-Allow-Origin': '*',
    // Add security headers to mitigate common attacks (OWASP API8:2023 - Security Misconfiguration)
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'self'",
  });
  res.end(JSON.stringify(data));
}

async function handleMx(domain, res) {
  try {
    const records = await dns.resolveMx(domain);
    sendJSON(res, 200, { domain, records });
  } catch (e) {
    sendJSON(res, 200, { domain, error: 'Servicio no disponible' });
  }
}

function smtpQuery(server, port) {
  return new Promise(resolve => {
    const socket = net.createConnection(port, server);
    let buffer = '';
    let ehloSent = false;
    const timer = setTimeout(() => {
      socket.destroy();
      resolve({ status: 'timeout' });
    }, 15000);

    socket.on('data', data => {
      buffer += data.toString();
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop();
      for (const line of lines) {
        if (!ehloSent && /^220 /.test(line)) {
          socket.write('EHLO example.com\r\n');
          ehloSent = true;
        } else if (ehloSent && /^250[ -]/.test(line)) {
          if (/SMTPUTF8/i.test(line)) {
            clearTimeout(timer);
            socket.end();
            return resolve({ status: 'supports' });
          }
          if (line.startsWith('250 ')) {
            clearTimeout(timer);
            socket.end();
            return resolve({ status: 'no' });
          }
        }
      }
    });

    socket.on('error', () => {
      clearTimeout(timer);
      resolve({ status: 'connection-error' });
    });

    socket.on('end', () => {
      clearTimeout(timer);
      resolve({ status: 'no' });
    });
  });
}

async function checkSmtpUtf8(server) {
  // Try common SMTP ports for resilience
  const ports = [25, 587];
  let last = { status: 'connection-error' };
  for (const port of ports) {
    const res = await smtpQuery(server, port);
    if (res.status === 'supports') return res;
    if (res.status === 'no' && last.status !== 'supports') last = res;
    if (res.status === 'timeout' || res.status === 'connection-error') last = res;
  }
  return last;
}

async function handleSmtpUtf8(domain, res) {
  try {
    const mx = await dns.resolveMx(domain);
    const results = [];
    for (const record of mx) {
      const { status } = await checkSmtpUtf8(record.exchange);
      results.push({ server: record.exchange, status });
    }
    sendJSON(res, 200, { domain, results });
  } catch (e) {
    sendJSON(res, 200, { domain, error: 'Servicio no disponible' });
  }
}

function safeAlgoLookup(algo) {
  // Only allow numeric keys that exist in ALGO_MAP
  return Object.prototype.hasOwnProperty.call(ALGO_MAP, algo) ? ALGO_MAP[algo] : String(algo);
}

async function dnssecGoogle(domain) {
  const result = { parent: false, child: false, algorithms: [] };
  try {
    const ds = await fetchJSON(`https://dns.google/resolve?name=${domain}&type=DS`);
    if (Array.isArray(ds.Answer) && ds.Answer.length > 0) {
      result.parent = true;
      ds.Answer.forEach(a => {
        const parts = a.data.split(' ');
        const algo = Number(parts[1]);
        result.algorithms.push(safeAlgoLookup(algo));
      });
    }
  } catch (e) {
    console.error(`Error fetching DS for ${domain}:`, e);
  }
  try {
    const dnskey = await fetchJSON(`https://dns.google/resolve?name=${domain}&type=DNSKEY`);
    if (Array.isArray(dnskey.Answer) && dnskey.Answer.length > 0) {
      result.child = true;
      dnskey.Answer.forEach(a => {
        const parts = a.data.split(' ');
        const algo = Number(parts[2]);
        result.algorithms.push(safeAlgoLookup(algo));
      });
    }
  } catch (e) {
    console.error(`Error fetching DNSKEY for ${domain}:`, e);
  }
  return result;
}

async function handleDnssec(domain, res) {
  const google = await dnssecGoogle(domain);
  const algorithms = [...new Set(google.algorithms.filter(Boolean))];
  const valid = google.parent && google.child;
  sendJSON(res, 200, { domain, methods: { google }, algorithms, valid });
}

async function handleDkim(domain, selector, res) {
  try {
    const txt = await dns.resolveTxt(`${selector}._domainkey.${domain}`);
    const flat = txt.flat().join('');
    const found = /v=DKIM1/i.test(flat);
    sendJSON(res, 200, { domain, selector, found });
  } catch (e) {
    sendJSON(res, 200, { domain, selector, found: false });
  }
}

function fetchJSON(target) {
  return new Promise((resolve, reject) => {
    https
      .get(target, r => {
        let data = '';
        r.on('data', chunk => (data += chunk));
        r.on('end', () => {
          try {
            resolve(JSON.parse(data));
          } catch (e) {
            reject(e);
          }
        });
      })
      .on('error', reject);
  });
}

function fetchText(target) {
  return new Promise((resolve, reject) => {
    https
      .get(target, r => {
        let data = '';
        r.on('data', chunk => (data += chunk));
        r.on('end', () => resolve(data));
      })
      .on('error', reject);
  });
}

async function rpkiValidity(ip) {
  try {
    const info = await fetchJSON(
      `https://stat.ripe.net/data/network-info/data.json?resource=${ip}`
    );
    const prefix =
      info?.data?.prefix || info?.data?.resources?.[0] || info?.data?.resource;
    const asn = info?.data?.asns?.[0]?.asn || info?.data?.asns?.[0] || null;
    if (!prefix || !asn) return { state: 'unknown', asn };

    const validators = [
      `https://stat.ripe.net/data/rpki-validation/data.json?resource=${prefix}&origin_asn=${asn}`,
      `https://rpki.cloudflare.com/api/v1/validity?prefix=${prefix}&asn=${asn}`
    ];

    for (const url of validators) {
      try {
        const val = await fetchJSON(url);
        const validity =
          val?.data?.validity || val?.state?.validity || val?.state || val?.validity;
        if (validity) return { state: String(validity).toLowerCase(), asn };
      } catch (e) {}
    }

    return { state: 'unknown', asn };
  } catch (e) {
    return { state: 'error', asn: null };
  }
}

async function handleRpki(domain, res) {
  try {
    const v4 = await dns.resolve4(domain).catch(() => []);
    const v6 = await dns.resolve6(domain).catch(() => []);
    const ips = [...v4, ...v6];
    if (!ips.length) return sendJSON(res, 200, { domain, error: 'Sin direcciones IP' });
    const results = [];
    for (const ip of ips) {
      const { state, asn } = await rpkiValidity(ip);
      results.push({ ip, state, asn });
    }
    const overall = results.every(r => r.state === 'valid');
    sendJSON(res, 200, { domain, results, valid: overall });
  } catch (e) {
    sendJSON(res, 200, { domain, error: 'Servicio no disponible' });
  }
}

async function handleWhois(domain, res) {
  try {
    let name = '';
    let country = '';
    try {
      const html = await fetchText(`https://www.whois.com/whois/${domain}`);
      const orgMatch = html.match(
        /Registrant Organization:\s*<\/div>\s*<div class="df-value">([^<]*)/i
      );
      if (orgMatch) name = orgMatch[1].trim();
      const countryMatch = html.match(
        /Registrant Country:\s*<\/div>\s*<div class="df-value">([^<]*)/i
      );
      if (countryMatch) country = countryMatch[1].trim();
    } catch (e) {
      // Log scraping errors but continue, as RDAP is a fallback.
      console.error(`Error scraping whois.com for ${domain}:`, e);
    }

    if (!name && !country) {
      const data = await fetchJSON(`https://rdap.org/domain/${domain}`);
      const registrant = data.entities?.find(e => e.roles?.includes('registrant'));
      const vcard = registrant?.vcardArray?.[1] || [];
      for (const item of vcard) {
        if (item[0] === 'fn') name = item[3];
        if (item[0] === 'adr') {
          const label = item[1]?.label || '';
          country = label.split('\n').pop();
        }
        if (item[0] === 'country') country = item[3];
      }
      if (!name && data.name) name = data.name;
    }

    sendJSON(res, 200, { domain, name, country });
  } catch (e) {
    console.error(`Error fetching WHOIS for ${domain}:`, e);
    sendJSON(res, 200, { domain, error: 'Servicio no disponible' });
  }
}

const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;

const server = http.createServer(async (req, res) => {
  const parsed = new URL(req.url, 'http://localhost');
  const segments = parsed.pathname.split('/').filter(Boolean);
  const route = segments[0];
  const domain = segments[1];

  // Input validation: Ensure the provided value is a valid domain format.
  if (!domain || !DOMAIN_REGEX.test(domain)) {
    return sendJSON(res, 400, { error: 'Invalid or missing domain' });
  }

  if (route === 'mx') return handleMx(domain, res);
  if (route === 'smtputf8') return handleSmtpUtf8(domain, res);
  if (route === 'dnssec') return handleDnssec(domain, res);
  if (route === 'dkim') return handleDkim(domain, parsed.searchParams.get('selector') || 'default', res);
  if (route === 'rpki') return handleRpki(domain, res);
  if (route === 'whois') return handleWhois(domain, res);

  sendJSON(res, 404, { error: 'Not found' });
});

// For production, it's recommended to run this behind a reverse proxy (like Nginx or Caddy)
// that handles HTTPS termination and to use https.createServer with valid certificates.
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Server running on port ${PORT}`));
