// Run: node server.js   (no dependencies; PORT env var optional)
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const DB = 'users.json';
const users = new Map(); // filled by load() at startup
const tokens = new Map(); // token -> username (lost on restart)

const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');

function createUser(name, pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  users.set(name, { salt, hash: hash(pw, salt) });
  persist('users', name, users.get(name));
}

function session(name) {
  const token = crypto.randomBytes(24).toString('hex');
  tokens.set(token, name);
  // Client parses "yyyy-MM-ddTHH:mm:ss.fff" as UTC, so drop the trailing Z
  const expires = new Date(Date.now() + 7 * 864e5).toISOString().slice(0, -1);
  return { UserToken: token, UserTokenExpiration: expires };
}

// Accepts form-encoded or JSON bodies (ServerManager decides which is sent)
function parse(body) {
  if (body.trim().startsWith('{')) {
    try { return JSON.parse(body); } catch { return {}; }
  }
  return Object.fromEntries(new URLSearchParams(body));
}

// ---- Track gallery (RequestHandler) ----
const TRACKS = 'circuits.json';
const tracks = {};

// ---- Storage: MongoDB if MONGODB_URI is set, otherwise local JSON files ----
let db = null;
const readJson = f => fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : {};

async function load() {
  if (process.env.MONGODB_URI) {
    const { MongoClient } = require('mongodb');
    const client = await new MongoClient(process.env.MONGODB_URI).connect();
    db = client.db('goldfish');
    for (const { _id, ...u } of await db.collection('users').find().toArray()) users.set(_id, u);
    for (const { _id, ...t } of await db.collection('tracks').find().toArray()) tracks[_id] = t;
    // Copy over anything from the local JSON files that the database doesn't have yet
    for (const [name, u] of Object.entries(readJson(DB))) {
      if (users.has(name)) continue;
      users.set(name, u);
      await db.collection('users').replaceOne({ _id: name }, u, { upsert: true });
    }
    for (const [key, t] of Object.entries(readJson(TRACKS))) {
      if (tracks[key]) continue;
      tracks[key] = t;
      await db.collection('tracks').replaceOne({ _id: Number(key) }, t, { upsert: true });
    }
  } else {
    for (const [k, v] of Object.entries(readJson(DB))) users.set(k, v);
    Object.assign(tracks, readJson(TRACKS));
  }
}

function persist(kind, id, value) {
  if (db) {
    db.collection(kind).replaceOne({ _id: id }, value, { upsert: true })
      .catch(e => console.error('DATABASE WRITE FAILED:', e.message));
  } else if (kind === 'users') {
    fs.writeFileSync(DB, JSON.stringify(Object.fromEntries(users)));
  } else {
    fs.writeFileSync(TRACKS, JSON.stringify(tracks));
  }
}
// The client formats floats in the device's locale, so "12,5" is possible
const num = v => Number(String(v).replace(',', '.')) || 0;
const getTrack = id => tracks[Number(id)];
const listEntry = t => ({
  circuitID: t.circuitID, // must be a JSON integer
  nbFavorites: t.nbFavorites,
  highscoreTimeSeconds: t.highscoreTimeSeconds,
  screenshot: t.screenshot,
});
const page = ({ start, quantity }, compare) => [200,
  Object.values(tracks).sort(compare).slice(num(start), num(start) + num(quantity)).map(listEntry)];

const routes = {
  'circuit/checkchecksumcreate': () => [200, {}],
  'circuit/createcircuit': ({ circuitSave, screenshot, circuitTimeSeconds }) => {
    if (!circuitSave) return [400, { error: 'missing circuitSave' }];
    let id;
    do { id = crypto.randomInt(1, 100000); } while (tracks[id]);
    tracks[id] = { circuitID: id, circuitSave, screenshot: screenshot || '',
      highscoreTimeSeconds: num(circuitTimeSeconds), nbFavorites: 0, created: Date.now() };
    persist('tracks', id, tracks[id]);
    return [200, { circuitID: id }];
  },
  'circuit/fetchcircuits/bydate': q => page(q, (a, b) => b.created - a.created),
  'circuit/fetchcircuits/bypopularity': q => page(q, (a, b) => b.nbFavorites - a.nbFavorites || b.created - a.created),
  'circuit/fetchcircuits/bycircuitids': ({ circuitIDs }) =>
    [200, String(circuitIDs || '').split(',').map(getTrack).filter(Boolean).map(listEntry)],
  'circuit/getcircuit': ({ circuitID }) => {
    const t = getTrack(circuitID);
    return t ? [200, { ...listEntry(t), circuitSave: t.circuitSave }] : [404, {}];
  },
  'circuit/completedcircuit': ({ circuitID, playersTimeSeconds, favorite }) => {
    const t = getTrack(circuitID);
    if (!t) return [404, {}];
    const time = num(playersTimeSeconds);
    if (time > 0 && (!t.highscoreTimeSeconds || time < t.highscoreTimeSeconds)) t.highscoreTimeSeconds = time;
    if (favorite === 'added') t.nbFavorites++;
    if (favorite === 'removed' && t.nbFavorites > 0) t.nbFavorites--;
    persist('tracks', t.circuitID, t);
    return [200, {}];
  },

  'user/getrandomusername': () => {
    let name;
    do { name = 'Player' + crypto.randomInt(100000, 1000000); } while (users.has(name));
    return [200, { UserName: name }];
  },
  'user/register': ({ UserName, Password }) => {
    if (!UserName || !Password) return [400, { error: 'missing fields' }];
    const u = users.get(UserName);
    if (u && hash(Password, u.salt) !== u.hash) return [409, { error: 'name taken' }];
    if (!u) createUser(UserName, Password);
    return [200, session(UserName)];
  },
  'user/login': ({ UserName, Password }) => {
    if (!UserName || !Password) return [400, { error: 'missing fields' }];
    const u = users.get(UserName);
    // Unknown name: adopt it, so saves made before this server existed still work
    if (!u) createUser(UserName, Password);
    else if (hash(Password, u.salt) !== u.hash) return [401, { error: 'bad password' }];
    return [200, session(UserName)];
  },
};

// ---- SBK.ServerRequestManager protocol (.../main.php) ----
// Actions whose caller passes ab_BinaryMode = false expect plain JSON back
const PLAIN_ACTIONS = new Set([]);
// name -> (data, blobs, deviceId) => ({ data, objs: [{ name, bytes }] })
const actions = {};

function mainPhp(raw, binaryLength, res) {
  const blobPart = raw.subarray(0, binaryLength);
  let msg;
  try {
    // Sent with a form content type but NOT url-encoded, so don't decode it
    msg = JSON.parse(raw.subarray(binaryLength).toString().replace(/^request=/, ''));
  } catch (e) {
    console.log('Bad main.php body:', e.message, raw.toString());
    res.writeHead(400);
    return res.end();
  }

  let offset = 0;
  const blobs = (msg.objs || []).map(o => {
    const bytes = blobPart.subarray(offset, offset += Number(o.slen));
    return { name: o.name, bytes }; // still encrypted if the client encrypted it
  });

  const handler = Object.hasOwn(actions, msg.action) ? actions[msg.action] : null;
  console.log('ACTION', msg.action, handler ? '' : 'UNKNOWN', JSON.stringify(msg.data), blobs.map(b => `${b.name}:${b.bytes.length}b`).join(' '));
  const out = handler ? handler(msg.data, blobs, msg.device_id) : {};

  const reply = { result: 1, data: out.data || {} };
  const objs = out.objs || [];
  if (objs.length) reply.objs = objs.map(o => ({ name: o.name, slen: String(o.bytes.length) }));
  const json = Buffer.from(JSON.stringify(reply));

  if (PLAIN_ACTIONS.has(msg.action)) return res.end(json);

  // Binary mode: 4-byte big-endian JSON length, JSON, then the blobs
  const length = Buffer.alloc(4);
  length.writeInt32BE(json.length);
  res.end(Buffer.concat([length, json, ...objs.map(o => o.bytes)]));
}

// ---- SaveGameManager upload (.../save.php): a backup of the local save files ----
// Keeps names from the client from escaping the backup folder
const safe = n => String(n).replace(/[^\w.-]/g, '_').replace(/^\.+/, '_') || '_';

function savePhp(raw, binaryLength, res) {
  if (process.env.RENDER) return res.end(); // Render sets this; skip save backups there
  try {
    const { data } = JSON.parse(raw.subarray(binaryLength).toString());
    const dir = `backups/${safe(data.id)}/${Date.now()}${data.flag ? '-corrupted' : ''}`;
    fs.mkdirSync(dir, { recursive: true });
    let offset = 0;
    for (const o of data.objs) {
      fs.writeFileSync(`${dir}/${safe(o.name)}`, raw.subarray(offset, offset += Number(o.slen)));
    }
    console.log('SAVE backup:', data.objs.length, 'file(s) in', dir);
    res.end();
  } catch (e) {
    console.log('Bad save.php body:', e.message);
    res.writeHead(400);
    res.end();
  }
}

load().then(() => http.createServer((req, res) => {
  const chunks = [];
  let size = 0;
  req.on('data', c => {
    size += c.length;
    if (size > 1e7) req.destroy(); else chunks.push(c);
  });
  req.on('end', () => { try {
    const raw = Buffer.concat(chunks);
    const url = new URL(req.url, 'http://localhost');
    // InternetReachabilityVerifier expects these exact plain-text replies
    if (url.pathname.endsWith('/checkConnection')) return res.end('SarbaSuccess');
    if (url.pathname.endsWith('/circuit/isAlive')) return res.end('200');
    if (url.pathname.endsWith('/save.php')) {
      return savePhp(raw, Number(url.searchParams.get('binary')) || 0, res);
    }
    if (url.pathname.endsWith('/main.php')) {
      return mainPhp(raw, Number(url.searchParams.get('binary')) || 0, res);
    }
    const body = raw.toString();
    const path = url.pathname.toLowerCase().replace(/^\/+|\/+$/g, '');
    // Match on the ending, since the real base URL may add a prefix like /api/
    const key = Object.keys(routes).find(r => path === r || path.endsWith('/' + r));
    const data = { ...Object.fromEntries(url.searchParams), ...parse(body) };

    console.log(req.method, req.url, key ? '' : `UNKNOWN ${req.headers['content-type'] || ''} ${body}`);
    const [status, json] = key ? routes[key](data) : [200, {}];
    if (path.includes('circuit/')) console.log('  ->', status, JSON.stringify(json).slice(0, 200));
    res.writeHead(status, { 'Content-Type': 'application/json' });
    // The client URL-decodes replies, which would corrupt the '+' in Base64 track data
    res.end(JSON.stringify(json).replace(/%/g, '%25').replace(/\+/g, '%2B'));
  } catch (e) {
    console.error('Bad request:', req.url, e.message);
    if (!res.headersSent) res.writeHead(400);
    res.end();
  } });
}).listen(PORT, '0.0.0.0', () => console.log(`Listening on ${PORT} (${Object.keys(tracks).length} tracks, storage: ${db ? 'MongoDB' : 'local files'})`))).catch(e => {
  console.error('Could not load data:', e.message);
  process.exit(1);
});
