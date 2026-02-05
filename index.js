const express = require('express');
const dns = require('dns');
const cors = require('cors');
const https = require('https');
const http = require('http');

const app = express();
const port = 5000;

app.use(cors());
app.use(express.json());

// HTTP check: backend fetches the URL (avoids browser CORS). Used by Frontend Monitoring Dashboard.
app.get('/http-check', (req, res) => {
  const url = req.query.url;
  if (!url || typeof url !== 'string') {
    return res.status(400).json({ up: false, errorMessage: 'Missing or invalid url query' });
  }
  let parsed;
  try {
    parsed = new URL(url.trim());
  } catch {
    return res.status(400).json({ up: false, errorMessage: 'Invalid URL' });
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return res.status(400).json({ up: false, errorMessage: 'URL must be http or https' });
  }

  const start = Date.now();
  const lib = parsed.protocol === 'https:' ? https : http;

  const request = lib.get(parsed.href, { timeout: 15000 }, (response) => {
    const responseTimeMs = Date.now() - start;
    response.resume(); // drain body so the connection can close
    const responseHeaders = response.headers || {};
    const requestHeaders = request.getHeaders ? request.getHeaders() : {};
    const remoteAddress = response.socket?.remoteAddress
      ? `${response.socket.remoteAddress}:${response.socket.remotePort || ''}`
      : null;
    res.json({
      up: true,
      statusCode: response.statusCode,
      statusMessage: response.statusMessage || null,
      responseTimeMs,
      responseHeaders: Object.fromEntries(Object.entries(responseHeaders)),
      requestHeaders: Object.fromEntries(Object.entries(requestHeaders)),
      remoteAddress: remoteAddress ? remoteAddress.replace(/:$/, '') : null,
    });
  });

  request.on('error', (err) => {
    const responseTimeMs = Date.now() - start;
    res.json({
      up: false,
      statusCode: null,
      responseTimeMs,
      errorMessage: err.message || 'Request failed',
    });
  });

  request.on('timeout', () => {
    request.destroy();
    const responseTimeMs = Date.now() - start;
    res.json({
      up: false,
      statusCode: null,
      responseTimeMs,
      errorMessage: 'Request timeout',
    });
  });
});

const safeLookup = (fn, domain) =>
    new Promise((resolve) => {
        try {
            fn(domain, (err, records) => {
                resolve(err ? [] : records);
            });
        } catch {
            resolve([]);
        }
    });

app.get('/dns-all', async (req, res) => {
    const domain = req.query.domain;
    if (!domain) {
        return res.status(400).json({ error: 'Domain is required' });
    }

    // Resolve A first (used for PTR)
    const A = await safeLookup(dns.resolve4, domain);

    const results = {
        A,
        AAAA: await safeLookup(dns.resolve6, domain),
        CNAME: await safeLookup(dns.resolveCname, domain),
        MX: await safeLookup(dns.resolveMx, domain),
        NS: await safeLookup(dns.resolveNs, domain),
        TXT: await safeLookup(dns.resolveTxt, domain),
        SRV: await safeLookup(dns.resolveSrv, domain),
        SOA: await safeLookup(dns.resolveSoa, domain),
        CAA: await safeLookup(dns.resolveCaa, domain),
        DS: await safeLookup(dns.resolveDs, domain),
        DNSKEY: await safeLookup(dns.resolveDnskey, domain),
        PTR: []
    };

    // PTR (Reverse lookup) 
    if (A.length > 0) {
        const ptrResults = [];
        for (const ip of A) {
            const ptr = await safeLookup(dns.reverse, ip);
            ptrResults.push({ ip, ptr });
        }
        results.PTR = ptrResults;
    }

    res.json({
        domain,
        results
    });
});

app.listen(port, () =>
    console.log(`DNS API running on http://localhost:${port}`)
);
