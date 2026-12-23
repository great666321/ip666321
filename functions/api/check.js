// Cloudflare Pages Function: keys stay in Pages environment variables (secrets),
// never in this public repository or in the browser.
// Required env vars: ABUSEIPDB_API_KEY, IPINFO_TOKEN,
// SCAMALYTICS_USERNAME, SCAMALYTICS_API_KEY
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
async function getJson(url, options) {
  const r = await fetch(url, options);
  const d = await r.json().catch(() => null);
  if (!r.ok || !d) throw new Error('upstream ' + r.status);
  return d;
}
export async function onRequestGet({ request, env }) {
  const ip = (new URL(request.url).searchParams.get('ip') || '').trim();
  if (!/^[0-9a-fA-F:.]+$/.test(ip)) return json({ error: 'invalid ip' }, 400);
  const out = { ip, configured: {
      abuseipdb: !!env.ABUSEIPDB_API_KEY,
      ipinfo: !!env.IPINFO_TOKEN,
      scamalytics: !!(env.SCAMALYTICS_USERNAME && env.SCAMALYTICS_API_KEY) },
    abuseipdb: null, ipinfo: null, scamalytics: null, errors: {} };
  const jobs = [];
  if (out.configured.abuseipdb) jobs.push((async () => {
    const d = await getJson('https://api.abuseipdb.com/api/v2/check?ipAddress=' + encodeURIComponent(ip) + '&maxAgeInDays=90',
      { headers: { Key: env.ABUSEIPDB_API_KEY, Accept: 'application/json' } });
    const a = d.data || {};
    out.abuseipdb = { score: a.abuseConfidenceScore, totalReports: a.totalReports,
      numDistinctUsers: a.numDistinctUsers, lastReportedAt: a.lastReportedAt,
      isTor: a.isTor, isWhitelisted: a.isWhitelisted, usageType: a.usageType,
      isp: a.isp, domain: a.domain, countryCode: a.countryCode };
  })().catch(e => { out.errors.abuseipdb = String(e.message || e); }));
  if (out.configured.ipinfo) jobs.push((async () => {
    const d = await getJson('https://ipinfo.io/' + encodeURIComponent(ip) + '/json?token=' + encodeURIComponent(env.IPINFO_TOKEN));
    out.ipinfo = { hostname: d.hostname, city: d.city, region: d.region, country: d.country,
      loc: d.loc, org: d.org, timezone: d.timezone, anycast: d.anycast, bogon: d.bogon,
      privacy: d.privacy || null, company: d.company || null, asn: d.asn || null };
  })().catch(e => { out.errors.ipinfo = String(e.message || e); }));
  if (out.configured.scamalytics) jobs.push((async () => {
    const u = 'https://api11.scamalytics.com/v3/' + encodeURIComponent(env.SCAMALYTICS_USERNAME) +
      '/?key=' + encodeURIComponent(env.SCAMALYTICS_API_KEY) + '&ip=' + encodeURIComponent(ip);
    const d = await getJson(u);
    const s = d.scamalytics || d;
    out.scamalytics = { score: s.scamalytics_score, risk: s.scamalytics_risk, proxy: s.scamalytics_proxy || null };
  })().catch(e => { out.errors.scamalytics = String(e.message || e); }));
  await Promise.all(jobs);
  return json(out);
}
