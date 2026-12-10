/**
 * ============================================================================
 * STUDYVERSE 2.0 — HARDENED CLOUDFLARE WORKER (ATOMIC GITHUB PUBLISHER)
 * ============================================================================
 * Endpoints:
 *   - GET  /api/auth/session  (Verifies Cloudflare Access JWT + Admin Allowlist)
 *   - POST /api/publish       (Streaming size cap, full cross-file validation,
 *                              & 1-commit atomic GitHub Git Data API update)
 *
 * Required Environment Variables (Cloudflare Dashboard -> Settings -> Variables):
 *   - GITHUB_OWNER          (e.g., "OMMSAIRAMMAHANTA")
 *   - GITHUB_REPO           (e.g., "sai")
 *   - GITHUB_BRANCH         (e.g., "main")
 *   - CF_ACCESS_TEAM_DOMAIN (e.g., "yourteam.cloudflareaccess.com")
 *   - CF_ACCESS_AUD         (Application Audience TAG from Cloudflare Access)
 *   - ALLOWED_ORIGIN        (e.g., "https://ommsairammahanta.github.io")
 *   - ALLOWED_ADMIN_EMAILS  (Comma-separated allowlist, e.g., "admin@example.com")
 *
 * Required Secret (Cloudflare Dashboard -> Settings -> Variables -> Add Secret):
 *   - GITHUB_TOKEN          (Fine-grained GitHub PAT with Contents: Read & Write)
 * ============================================================================
 */

const MAX_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB strict streaming request limit
const GITHUB_FETCH_TIMEOUT_MS = 12000;
const JWKS_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_BRANCH_CONFLICT_RETRIES = 2;

const TARGET_PATHS = {
  subjects: 'data/subjects.json',
  videos: 'data/videos.json',
  notes: 'data/notes.json',
  questions: 'data/questions.json',
};

let jwksCache = {
  issuer: '',
  expiresAt: 0,
  keysByKid: new Map(),
};

/* ----------------------------------------------------------------------------
   1. RUNTIME ENVIRONMENT VALIDATION & CORS HEADERS
   ---------------------------------------------------------------------------- */
function validateRuntimeConfig(env) {
  const required = [
    'GITHUB_OWNER',
    'GITHUB_REPO',
    'GITHUB_BRANCH',
    'CF_ACCESS_TEAM_DOMAIN',
    'CF_ACCESS_AUD',
    'ALLOWED_ORIGIN',
    'ALLOWED_ADMIN_EMAILS',
    'GITHUB_TOKEN',
  ];

  const missing = required.filter((key) => !env[key] || String(env[key]).trim() === '');
  if (missing.length > 0) {
    return {
      ok: false,
      error: `Server misconfiguration: missing required environment variable(s): ${missing.join(', ')}.`,
    };
  }

  const allowedOrigin = String(env.ALLOWED_ORIGIN).trim().replace(/\/+$/, '');
  if (allowedOrigin === '*' || !allowedOrigin.startsWith('https://')) {
    return {
      ok: false,
      error: 'Server misconfiguration: ALLOWED_ORIGIN must be an explicit https:// origin (wildcard * is forbidden when credentials are enabled).',
    };
  }

  const allowlist = String(env.ALLOWED_ADMIN_EMAILS)
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);

  if (allowlist.length === 0) {
    return {
      ok: false,
      error: 'Server misconfiguration: ALLOWED_ADMIN_EMAILS must include at least one authorized admin email.',
    };
  }

  const rawTeam = String(env.CF_ACCESS_TEAM_DOMAIN).trim().replace(/^https?:\/\//, '').replace(/\/+$/, '');

  return {
    ok: true,
    config: {
      githubOwner: String(env.GITHUB_OWNER).trim(),
      githubRepo: String(env.GITHUB_REPO).trim(),
      githubBranch: String(env.GITHUB_BRANCH).trim(),
      teamDomain: rawTeam,
      issuerUrl: `https://${rawTeam}`,
      audience: String(env.CF_ACCESS_AUD).trim(),
      allowedOrigin,
      allowedAdminEmails: new Set(allowlist),
      githubToken: String(env.GITHUB_TOKEN).trim(),
    },
  };
}

function buildCorsHeaders(allowedOrigin, requestOrigin) {
  const originToReflect = requestOrigin && requestOrigin === allowedOrigin ? allowedOrigin : allowedOrigin;
  return {
    'Access-Control-Allow-Origin': originToReflect,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Accept, Cf-Access-Jwt-Assertion',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}

function jsonResponse(body, status, corsHeaders) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...corsHeaders,
    },
  });
}

/* ----------------------------------------------------------------------------
   2. STREAMING REQUEST BODY READER (ENFORCES HARD BYTE CAP BEFORE PARSING)
   ---------------------------------------------------------------------------- */
async function readJsonBodyWithSizeLimit(request, maxBytes) {
  if (!request.body) {
    return { ok: false, status: 400, error: 'Missing request body.' };
  }

  const contentLengthHeader = request.headers.get('Content-Length');
  if (contentLengthHeader !== null) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await request.body.cancel();
      } catch {
        // Ignore cancel errors
      }
      return { ok: false, status: 413, error: `Request payload exceeds maximum allowed size (${maxBytes} bytes).` };
    }
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          try {
            await reader.cancel('Payload size limit exceeded');
          } catch {
            // Ignore cancel errors
          }
          return {
            ok: false,
            status: 413,
            error: `Request payload exceeds maximum allowed size (${maxBytes} bytes).`,
          };
        }
        chunks.push(value);
      }
    }
  } catch {
    return { ok: false, status: 400, error: 'Failed while streaming request body.' };
  }

  if (totalBytes === 0) {
    return { ok: false, status: 400, error: 'Empty request body.' };
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let rawText;
  try {
    rawText = new TextDecoder('utf-8', { fatal: true }).decode(combined);
  } catch {
    return { ok: false, status: 400, error: 'Request body must be valid UTF-8.' };
  }

  try {
    const parsed = JSON.parse(rawText);
    return { ok: true, data: parsed };
  } catch {
    return { ok: false, status: 400, error: 'Malformed JSON payload.' };
  }
}

/* ----------------------------------------------------------------------------
   3. CLOUDFLARE ACCESS JWT (RS256 + JWKS) & ALLOWLIST VERIFICATION
   ---------------------------------------------------------------------------- */
function base64UrlToUint8Array(base64Url) {
  const padded = base64Url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (base64Url.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function extractCloudflareAccessJwt(request) {
  const headerJwt = request.headers.get('Cf-Access-Jwt-Assertion');
  if (headerJwt && headerJwt.trim()) {
    return headerJwt.trim();
  }

  const cookieHeader = request.headers.get('Cookie') || '';
  const cookies = cookieHeader.split(';');
  for (const part of cookies) {
    const [k, ...rest] = part.trim().split('=');
    if (k === 'CF_Authorization' && rest.length > 0) {
      return rest.join('=').trim();
    }
  }
  return '';
}

async function getCloudflarePublicKey(issuerUrl, kid, forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && jwksCache.issuer === issuerUrl && now < jwksCache.expiresAt && jwksCache.keysByKid.has(kid)) {
    return jwksCache.keysByKid.get(kid);
  }

  const certsUrl = `${issuerUrl}/cdn-cgi/access/certs`;
  const res = await fetchWithTimeout(certsUrl, { method: 'GET', headers: { Accept: 'application/json' } }, 8000);
  if (!res.ok) {
    throw new Error(`Unable to fetch Cloudflare Access JWKS keys (HTTP ${res.status}).`);
  }

  const jwks = await res.json();
  if (!jwks || !Array.isArray(jwks.keys)) {
    throw new Error('Invalid JWKS response from Cloudflare Access.');
  }

  const nextMap = new Map();
  for (const jwk of jwks.keys) {
    if (jwk.kty === 'RSA' && jwk.kid) {
      const cryptoKey = await crypto.subtle.importKey(
        'jwk',
        jwk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify']
      );
      nextMap.set(jwk.kid, cryptoKey);
    }
  }

  jwksCache = {
    issuer: issuerUrl,
    expiresAt: now + JWKS_CACHE_TTL_MS,
    keysByKid: nextMap,
  };

  return nextMap.get(kid) || null;
}

async function verifyCloudflareAccessRequest(request, config) {
  const token = extractCloudflareAccessJwt(request);
  if (!token) {
    return {
      ok: false,
      status: 401,
      error: 'Missing Cloudflare Access authentication token. Sign in via Cloudflare Access first.',
    };
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    return { ok: false, status: 401, error: 'Malformed JWT structure.' };
  }

  let header;
  let claims;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[1])));
  } catch {
    return { ok: false, status: 401, error: 'Unable to decode JWT header or claims.' };
  }

  if (header.alg !== 'RS256' || !header.kid) {
    return { ok: false, status: 401, error: 'Unsupported JWT algorithm or missing key ID.' };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const clockSkewSec = 30;

  if (typeof claims.exp !== 'number' || nowSec >= claims.exp + clockSkewSec) {
    return { ok: false, status: 401, error: 'Cloudflare Access session has expired. Please sign in again.' };
  }

  if (typeof claims.nbf === 'number' && nowSec + clockSkewSec < claims.nbf) {
    return { ok: false, status: 401, error: 'JWT token is not active yet (nbf claim).' };
  }

  const tokenIssuer = String(claims.iss || '').replace(/\/+$/, '');
  if (tokenIssuer !== config.issuerUrl) {
    return { ok: false, status: 401, error: 'Invalid JWT issuer.' };
  }

  const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audList.includes(config.audience)) {
    return { ok: false, status: 401, error: 'Invalid JWT audience.' };
  }

  let publicKey = await getCloudflarePublicKey(config.issuerUrl, header.kid, false);
  if (!publicKey) {
    publicKey = await getCloudflarePublicKey(config.issuerUrl, header.kid, true);
  }
  if (!publicKey) {
    return { ok: false, status: 401, error: 'Signing key not found in Cloudflare Access JWKS.' };
  }

  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const signatureBytes = base64UrlToUint8Array(parts[2]);
  const isSignatureValid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    publicKey,
    signatureBytes,
    signingInput
  );

  if (!isSignatureValid) {
    return { ok: false, status: 401, error: 'Invalid JWT signature.' };
  }

  const email = String(claims.email || '').trim().toLowerCase();
  if (!email || !config.allowedAdminEmails.has(email)) {
    return {
      ok: false,
      status: 403,
      error: 'Forbidden: Authenticated user is not in the authorized admin email allowlist.',
    };
  }

  return { ok: true, email };
}

/* ----------------------------------------------------------------------------
   4. STRICT SERVER-SIDE DATASET & CROSS-FILE RELATIONSHIP VALIDATION
   ---------------------------------------------------------------------------- */
function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function isNonEmptyString(val) {
  return typeof val === 'string' && val.trim().length > 0;
}

function validateYouTubeUrlServer(rawUrl) {
  if (!isNonEmptyString(rawUrl)) return null;
  let u;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  const host = u.hostname.replace(/^www\./, '').toLowerCase();
  let vid = '';
  if (host === 'youtu.be') {
    vid = u.pathname.split('/').filter(Boolean)[0] || '';
  } else if (host === 'youtube.com' || host === 'm.youtube.com') {
    if (u.pathname === '/watch') vid = u.searchParams.get('v') || '';
    else if (u.pathname.startsWith('/embed/') || u.pathname.startsWith('/shorts/') || u.pathname.startsWith('/live/')) {
      vid = u.pathname.split('/')[2] || '';
    }
  }
  return /^[a-zA-Z0-9_-]{11}$/.test(vid) ? vid : null;
}

function validatePdfNoteUrlServer(rawUrl) {
  if (!isNonEmptyString(rawUrl)) return null;
  let u;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    return null;
  }
  if (u.protocol !== 'https:') return null;
  const host = u.hostname.replace(/^www\./, '').toLowerCase();
  if (host === 'drive.google.com' || host === 'docs.google.com') {
    const match = u.pathname.match(/\/d\/([a-zA-Z0-9_-]{15,})/);
    const fid = match ? match[1] : (u.searchParams.get('id') || '');
    return /^[a-zA-Z0-9_-]{15,}$/.test(fid) ? { sourceType: 'gdrive', fileId: fid } : null;
  }
  if (u.pathname.toLowerCase().endsWith('.pdf')) {
    return { sourceType: 'direct-pdf', fileId: 'direct-pdf' };
  }
  return null;
}

function validatePublishDatasets(payload) {
  if (!isPlainObject(payload) || !isPlainObject(payload.datasets)) {
    return { ok: false, error: 'Request payload must be an object containing "datasets".' };
  }

  const { subjects, videos, notes, questions } = payload.datasets;
  if (!Array.isArray(subjects) || !Array.isArray(videos) || !Array.isArray(notes) || !Array.isArray(questions)) {
    return { ok: false, error: 'All four datasets (subjects, videos, notes, questions) must be JSON root arrays.' };
  }

  // 1. Validate subjects.json
  const seenSubjectIds = new Set();
  const seenChapterIds = new Set();
  const seenTopicIds = new Set();
  const hierarchyMap = new Map();
  const cleanSubjects = [];

  for (let i = 0; i < subjects.length; i++) {
    const s = subjects[i];
    if (!isPlainObject(s) || !isNonEmptyString(s.id) || !isNonEmptyString(s.name) || !Array.isArray(s.chapters)) {
      return { ok: false, error: `subjects[${i}]: Invalid subject record or missing required fields (id, name, chapters).` };
    }
    const sid = s.id.trim();
    if (seenSubjectIds.has(sid)) {
      return { ok: false, error: `subjects[${i}]: Duplicate subject id "${sid}".` };
    }
    seenSubjectIds.add(sid);

    const chMap = new Map();
    const cleanChapters = [];

    for (let j = 0; j < s.chapters.length; j++) {
      const c = s.chapters[j];
      if (!isPlainObject(c) || !isNonEmptyString(c.id) || !isNonEmptyString(c.title) || !Array.isArray(c.topics)) {
        return { ok: false, error: `subjects[${i}].chapters[${j}]: Invalid chapter record or missing required fields (id, title, topics).` };
      }
      const cid = c.id.trim();
      if (seenChapterIds.has(cid)) {
        return { ok: false, error: `subjects[${i}].chapters[${j}]: Duplicate chapter id "${cid}".` };
      }
      seenChapterIds.add(cid);

      const tpSet = new Set();
      const cleanTopics = [];

      for (let k = 0; k < c.topics.length; k++) {
        const t = c.topics[k];
        if (!isPlainObject(t) || !isNonEmptyString(t.id) || !isNonEmptyString(t.title)) {
          return { ok: false, error: `subjects[${i}].chapters[${j}].topics[${k}]: Invalid topic record or missing required fields (id, title).` };
        }
        const tid = t.id.trim();
        if (seenTopicIds.has(tid)) {
          return { ok: false, error: `subjects[${i}].chapters[${j}].topics[${k}]: Duplicate topic id "${tid}".` };
        }
        seenTopicIds.add(tid);
        tpSet.add(tid);

        cleanTopics.push({
          id: tid,
          title: t.title.trim(),
          description: typeof t.description === 'string' ? t.description : '',
          order: typeof t.order === 'number' && Number.isFinite(t.order) ? t.order : k + 1,
          updatedAt: isNonEmptyString(t.updatedAt) ? t.updatedAt.trim() : new Date().toISOString(),
        });
      }

      chMap.set(cid, tpSet);
      cleanChapters.push({
        id: cid,
        title: c.title.trim(),
        order: typeof c.order === 'number' && Number.isFinite(c.order) ? c.order : j + 1,
        topics: cleanTopics,
      });
    }

    hierarchyMap.set(sid, chMap);
    cleanSubjects.push({
      id: sid,
      name: s.name.trim(),
      code: typeof s.code === 'string' ? s.code.trim() : '',
      semester: s.semester !== undefined && s.semester !== null ? s.semester : '',
      description: typeof s.description === 'string' ? s.description : '',
      color: typeof s.color === 'string' && /^#[0-9a-fA-F]{6}$/.test(s.color.trim()) ? s.color.trim() : '#5577B8',
      chapters: cleanChapters,
    });
  }

  const checkHierarchy = (rec, label, idx) => {
    const chMap = hierarchyMap.get(rec.subjectId);
    if (!chMap) return `${label}[${idx}] ("${rec.id}"): Invalid subjectId "${rec.subjectId}".`;
    const tpSet = chMap.get(rec.chapterId);
    if (!tpSet) return `${label}[${idx}] ("${rec.id}"): Chapter "${rec.chapterId}" does not belong to subject "${rec.subjectId}".`;
    if (!tpSet.has(rec.topicId)) return `${label}[${idx}] ("${rec.id}"): Topic "${rec.topicId}" does not belong to chapter "${rec.chapterId}".`;
    return null;
  };

  // 2. Validate videos.json
  const seenVideoIds = new Set();
  const cleanVideos = [];
  for (let i = 0; i < videos.length; i++) {
    const v = videos[i];
    if (!isPlainObject(v) || !isNonEmptyString(v.id) || !isNonEmptyString(v.subjectId) || !isNonEmptyString(v.chapterId) || !isNonEmptyString(v.topicId) || !isNonEmptyString(v.title) || !isNonEmptyString(v.youtubeUrl)) {
      return { ok: false, error: `videos[${i}]: Missing required fields (id, subjectId, chapterId, topicId, title, youtubeUrl).` };
    }
    const vid = v.id.trim();
    if (seenVideoIds.has(vid)) return { ok: false, error: `videos[${i}]: Duplicate video id "${vid}".` };
    seenVideoIds.add(vid);

    const parsedYtId = validateYouTubeUrlServer(v.youtubeUrl);
    if (!parsedYtId) return { ok: false, error: `videos[${i}] ("${vid}"): Invalid YouTube URL.` };
    if (isNonEmptyString(v.videoId) && v.videoId.trim() !== parsedYtId) {
      return { ok: false, error: `videos[${i}] ("${vid}"): videoId mismatch with youtubeUrl.` };
    }

    const record = {
      id: vid,
      subjectId: v.subjectId.trim(),
      chapterId: v.chapterId.trim(),
      topicId: v.topicId.trim(),
      title: v.title.trim(),
      description: typeof v.description === 'string' ? v.description : '',
      youtubeUrl: `https://www.youtube.com/watch?v=${parsedYtId}`,
      videoId: parsedYtId,
    };
    const relErr = checkHierarchy(record, 'videos', i);
    if (relErr) return { ok: false, error: relErr };
    cleanVideos.push(record);
  }

  // 3. Validate notes.json
  const seenNoteIds = new Set();
  const cleanNotes = [];
  for (let i = 0; i < notes.length; i++) {
    const n = notes[i];
    if (!isPlainObject(n) || !isNonEmptyString(n.id) || !isNonEmptyString(n.subjectId) || !isNonEmptyString(n.chapterId) || !isNonEmptyString(n.topicId) || !isNonEmptyString(n.title) || !isNonEmptyString(n.driveUrl)) {
      return { ok: false, error: `notes[${i}]: Missing required fields (id, subjectId, chapterId, topicId, title, driveUrl).` };
    }
    const nid = n.id.trim();
    if (seenNoteIds.has(nid)) return { ok: false, error: `notes[${i}]: Duplicate note id "${nid}".` };
    seenNoteIds.add(nid);

    const parsedPdf = validatePdfNoteUrlServer(n.driveUrl);
    if (!parsedPdf) return { ok: false, error: `notes[${i}] ("${nid}"): Invalid Google Drive or direct HTTPS PDF URL.` };
    if (isNonEmptyString(n.sourceType) && n.sourceType !== parsedPdf.sourceType) {
      return { ok: false, error: `notes[${i}] ("${nid}"): sourceType "${n.sourceType}" does not match URL.` };
    }

    const record = {
      id: nid,
      subjectId: n.subjectId.trim(),
      chapterId: n.chapterId.trim(),
      topicId: n.topicId.trim(),
      title: n.title.trim(),
      description: typeof n.description === 'string' ? n.description : '',
      driveUrl: parsedPdf.sourceType === 'gdrive' ? `https://drive.google.com/file/d/${parsedPdf.fileId}/view` : n.driveUrl.trim(),
      fileId: parsedPdf.fileId,
      sourceType: parsedPdf.sourceType,
    };
    const relErr = checkHierarchy(record, 'notes', i);
    if (relErr) return { ok: false, error: relErr };
    cleanNotes.push(record);
  }

  // 4. Validate questions.json
  const seenQuestionIds = new Set();
  const cleanQuestions = [];
  for (let i = 0; i < questions.length; i++) {
    const q = questions[i];
    if (!isPlainObject(q) || !isNonEmptyString(q.id) || !isNonEmptyString(q.subjectId) || !isNonEmptyString(q.chapterId) || !isNonEmptyString(q.topicId) || !isNonEmptyString(q.question) || !Array.isArray(q.options)) {
      return { ok: false, error: `questions[${i}]: Missing required fields (id, subjectId, chapterId, topicId, question, options).` };
    }
    const qid = q.id.trim();
    if (seenQuestionIds.has(qid)) return { ok: false, error: `questions[${i}]: Duplicate question id "${qid}".` };
    seenQuestionIds.add(qid);

    const cleanOpts = [];
    for (let o = 0; o < q.options.length; o++) {
      if (!isNonEmptyString(q.options[o])) {
        return { ok: false, error: `questions[${i}] ("${qid}").options[${o}]: Must be a non-empty string.` };
      }
      cleanOpts.push(q.options[o].trim());
    }

    let corrIdx = null;
    if (cleanOpts.length === 0) {
      if (q.correctOption !== null && q.correctOption !== undefined) {
        return { ok: false, error: `questions[${i}] ("${qid}"): Descriptive question must have correctOption: null.` };
      }
      if (!isNonEmptyString(q.answer)) {
        return { ok: false, error: `questions[${i}] ("${qid}"): Descriptive question must have non-empty answer.` };
      }
    } else {
      if (cleanOpts.length < 2) {
        return { ok: false, error: `questions[${i}] ("${qid}"): MCQ must have at least 2 options.` };
      }
      if (typeof q.correctOption !== 'number' || !Number.isInteger(q.correctOption) || q.correctOption < 0 || q.correctOption >= cleanOpts.length) {
        return { ok: false, error: `questions[${i}] ("${qid}"): Invalid correctOption index.` };
      }
      corrIdx = q.correctOption;
    }

    const record = {
      id: qid,
      subjectId: q.subjectId.trim(),
      chapterId: q.chapterId.trim(),
      topicId: q.topicId.trim(),
      question: q.question.trim(),
      options: cleanOpts,
      correctOption: corrIdx,
      answer: isNonEmptyString(q.answer) ? q.answer.trim() : (corrIdx !== null ? cleanOpts[corrIdx] : ''),
      explanation: typeof q.explanation === 'string' ? q.explanation.trim() : '',
    };
    const relErr = checkHierarchy(record, 'questions', i);
    if (relErr) return { ok: false, error: relErr };
    cleanQuestions.push(record);
  }

  return {
    ok: true,
    datasets: {
      subjects: cleanSubjects,
      videos: cleanVideos,
      notes: cleanNotes,
      questions: cleanQuestions,
    },
  };
}

/* ----------------------------------------------------------------------------
   5. GITHUB GIT DATA API — ATOMIC 1-COMMIT PUBLISHER WITH AMBIGUITY RECOVERY
   ---------------------------------------------------------------------------- */
async function fetchWithTimeout(url, options = {}, timeoutMs = GITHUB_FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function githubApiRequest(config, method, endpointPath, bodyObj = null) {
  const url = `https://api.github.com/repos/${encodeURIComponent(config.githubOwner)}/${encodeURIComponent(config.githubRepo)}${endpointPath}`;
  const headers = {
    Authorization: `Bearer ${config.githubToken}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'STUDYVERSE-2.0-Cloudflare-Worker',
  };
  if (bodyObj !== null) {
    headers['Content-Type'] = 'application/json';
  }

  let res;
  try {
    res = await fetchWithTimeout(url, {
      method,
      headers,
      body: bodyObj !== null ? JSON.stringify(bodyObj) : undefined,
    });
  } catch (err) {
    const isAbort = err && err.name === 'AbortError';
    return {
      ok: false,
      ambiguous: method === 'PATCH',
      status: 504,
      error: isAbort ? 'GitHub API request timed out.' : 'Network failure while contacting GitHub API.',
    };
  }

  let data = null;
  try {
    const text = await res.text();
    if (text && text.length <= 2 * 1024 * 1024) {
      data = JSON.parse(text);
    }
  } catch {
    return {
      ok: false,
      ambiguous: method === 'PATCH',
      status: res.status || 502,
      error: 'Received invalid JSON response from GitHub API.',
    };
  }

  if (!res.ok) {
    const mapStatusMessage = {
      401: 'GitHub authentication failed (401). Check GITHUB_TOKEN secret.',
      403: 'GitHub permission denied or rate limit exceeded (403).',
      404: 'GitHub repository or branch not found (404).',
      409: 'GitHub branch reference conflict (409).',
      422: 'GitHub rejected commit or non-fast-forward update (422).',
      429: 'GitHub API rate limit exceeded (429). Retry shortly.',
    };
    return {
      ok: false,
      ambiguous: false,
      status: res.status,
      error: mapStatusMessage[res.status] || `GitHub API error (HTTP ${res.status}).`,
    };
  }

  return { ok: true, status: res.status, data };
}

async function publishDatasetsAtomically(config, datasets, adminEmail) {
  const encodedBranch = encodeURIComponent(config.githubBranch);

  for (let attempt = 0; attempt <= MAX_BRANCH_CONFLICT_RETRIES; attempt++) {
    // Step 1: Get latest branch reference
    const refRes = await githubApiRequest(config, 'GET', `/git/ref/heads/${encodedBranch}`);
    if (!refRes.ok || !refRes.data?.object?.sha) {
      return { ok: false, status: refRes.status || 502, error: refRes.error || 'Failed to read branch HEAD reference.' };
    }
    const parentCommitSha = refRes.data.object.sha;

    // Step 2: Retrieve latest commit to get base tree SHA
    const commitRes = await githubApiRequest(config, 'GET', `/git/commits/${parentCommitSha}`);
    if (!commitRes.ok || !commitRes.data?.tree?.sha) {
      return { ok: false, status: commitRes.status || 502, error: commitRes.error || 'Failed to read parent commit tree.' };
    }
    const baseTreeSha = commitRes.data.tree.sha;

    // Step 3: Create four blobs in parallel
    const keys = ['subjects', 'videos', 'notes', 'questions'];
    const blobResults = await Promise.all(
      keys.map(async (key) => {
        const contentStr = JSON.stringify(datasets[key], null, 2) + '\n';
        const res = await githubApiRequest(config, 'POST', '/git/blobs', {
          content: contentStr,
          encoding: 'utf-8',
        });
        return { key, path: TARGET_PATHS[key], res };
      })
    );

    const failedBlob = blobResults.find((b) => !b.res.ok || !b.res.data?.sha);
    if (failedBlob) {
      return {
        ok: false,
        status: failedBlob.res.status || 502,
        error: `Failed to create Git blob for ${failedBlob.path}: ${failedBlob.res.error}`,
      };
    }

    // Step 4: Create ONE new tree containing all four JSON files
    const treeEntries = blobResults.map((b) => ({
      path: b.path,
      mode: '100644',
      type: 'blob',
      sha: b.res.data.sha,
    }));

    const treeRes = await githubApiRequest(config, 'POST', '/git/trees', {
      base_tree: baseTreeSha,
      tree: treeEntries,
    });
    if (!treeRes.ok || !treeRes.data?.sha) {
      return { ok: false, status: treeRes.status || 502, error: treeRes.error || 'Failed to create atomic Git tree.' };
    }
    const newTreeSha = treeRes.data.sha;

    // Step 5: Create ONE commit pointing to the new tree & parent commit
    const newCommitRes = await githubApiRequest(config, 'POST', '/git/commits', {
      message: `chore(studyverse): publish academic datasets (${new Date().toISOString()})`,
      tree: newTreeSha,
      parents: [parentCommitSha],
      author: {
        name: 'STUDYVERSE 2.0 Publisher',
        email: adminEmail,
        date: new Date().toISOString(),
      },
    });
    if (!newCommitRes.ok || !newCommitRes.data?.sha) {
      return { ok: false, status: newCommitRes.status || 502, error: newCommitRes.error || 'Failed to create Git commit.' };
    }
    const newCommitSha = newCommitRes.data.sha;

    // Step 6: Update branch reference with force: false
    const patchRes = await githubApiRequest(config, 'PATCH', `/git/refs/heads/${encodedBranch}`, {
      sha: newCommitSha,
      force: false,
    });

    if (patchRes.ok) {
      return {
        ok: true,
        commitSha: newCommitSha,
        updatedFiles: Object.values(TARGET_PATHS),
      };
    }

    // Ambiguous branch update recovery: verify whether GitHub already advanced HEAD to newCommitSha
    if (patchRes.ambiguous) {
      const verifyRefRes = await githubApiRequest(config, 'GET', `/git/ref/heads/${encodedBranch}`);
      if (verifyRefRes.ok && verifyRefRes.data?.object?.sha === newCommitSha) {
        return {
          ok: true,
          commitSha: newCommitSha,
          updatedFiles: Object.values(TARGET_PATHS),
        };
      }
      return {
        ok: false,
        status: 502,
        error: 'Branch update status could not be confirmed after network interruption. Please refresh and verify before retrying.',
      };
    }

    // Concurrent branch update conflict (409 / 422): rebuild from fresh HEAD on next iteration
    if ((patchRes.status === 409 || patchRes.status === 422) && attempt < MAX_BRANCH_CONFLICT_RETRIES) {
      continue;
    }

    return {
      ok: false,
      status: patchRes.status || 502,
      error: patchRes.error || 'Failed to update branch reference on GitHub.',
    };
  }

  return {
    ok: false,
    status: 409,
    error: 'Concurrent publish conflict persisted after retries. Please refresh and try again.',
  };
}

/* ----------------------------------------------------------------------------
   6. MAIN CLOUDFLARE WORKER FETCH HANDLER
   ---------------------------------------------------------------------------- */
export default {
  async fetch(request, env) {
    const runtime = validateRuntimeConfig(env);
    const requestOrigin = request.headers.get('Origin') || '';

    if (!runtime.ok) {
      return new Response(JSON.stringify({ ok: false, error: runtime.error }), {
        status: 500,
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
      });
    }

    const { config } = runtime;
    const corsHeaders = buildCorsHeaders(config.allowedOrigin, requestOrigin);

    // Handle CORS preflight cleanly
    if (request.method === 'OPTIONS') {
      if (requestOrigin && requestOrigin !== config.allowedOrigin) {
        return new Response(null, { status: 403, headers: corsHeaders });
      }
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Reject cross-origin requests from unauthorized origins
    if (requestOrigin && requestOrigin !== config.allowedOrigin) {
      return jsonResponse({ ok: false, error: 'Origin not allowed by CORS policy.' }, 403, corsHeaders);
    }

    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, '') || '/';

    // Endpoint 1: GET /api/auth/session
    if (request.method === 'GET' && pathname === '/api/auth/session') {
      const auth = await verifyCloudflareAccessRequest(request, config);
      if (!auth.ok) {
        return jsonResponse({ ok: false, authenticated: false, error: auth.error }, auth.status, corsHeaders);
      }
      return jsonResponse(
        {
          ok: true,
          authenticated: true,
          email: auth.email,
        },
        200,
        corsHeaders
      );
    }

    // Endpoint 2: POST /api/publish
    if (request.method === 'POST' && pathname === '/api/publish') {
      const auth = await verifyCloudflareAccessRequest(request, config);
      if (!auth.ok) {
        return jsonResponse({ ok: false, error: auth.error }, auth.status, corsHeaders);
      }

      const bodyRead = await readJsonBodyWithSizeLimit(request, MAX_PAYLOAD_BYTES);
      if (!bodyRead.ok) {
        return jsonResponse({ ok: false, error: bodyRead.error }, bodyRead.status, corsHeaders);
      }

      const validation = validatePublishDatasets(bodyRead.data);
      if (!validation.ok) {
        return jsonResponse({ ok: false, error: validation.error }, 422, corsHeaders);
      }

      const publishResult = await publishDatasetsAtomically(config, validation.datasets, auth.email);
      if (!publishResult.ok) {
        return jsonResponse({ ok: false, error: publishResult.error }, publishResult.status, corsHeaders);
      }

      return jsonResponse(
        {
          ok: true,
          message: 'All 4 JSON datasets were published atomically in a single Git commit.',
          commitSha: publishResult.commitSha,
          updatedFiles: publishResult.updatedFiles,
        },
        200,
        corsHeaders
      );
    }

    // Root info route (helpful when admin opens Worker URL in browser to sign in via Cloudflare Access)
    if (request.method === 'GET' && pathname === '/') {
      const auth = await verifyCloudflareAccessRequest(request, config);
      if (!auth.ok) {
        return jsonResponse({ ok: false, error: auth.error }, auth.status, corsHeaders);
      }
      return jsonResponse(
        {
          ok: true,
          service: 'STUDYVERSE 2.0 Cloudflare Access Publisher',
          authenticatedAdmin: auth.email,
          message: 'Cloudflare Access session active. You may return to STUDYVERSE 2.0 and click Verify Cloudflare Session.',
        },
        200,
        corsHeaders
      );
    }

    return jsonResponse({ ok: false, error: 'Route not found.' }, 404, corsHeaders);
  },
};
