# TN Votes — Project Documentation

## Overview

TN Votes is a Flask-based Tamil Nadu Chief Minister preference polling portal. It uses **eAadhaar download verification** as the identity gate before allowing a voter to cast their vote. Instead of traditional email OTP, voters must successfully download their eAadhaar from UIDAI's portal — which is embedded directly inside the app via a reverse proxy iframe.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3, Flask 3.0 |
| Database | SQLite via Flask-SQLAlchemy |
| Identity Verification | UIDAI myAadhaar reverse proxy (curl_cffi) |
| TLS Fingerprint Spoofing | curl_cffi `chrome120` impersonation |
| Frontend | Jinja2 templates, vanilla JS |
| Static Files | Flask static (`/_s/` path) |

---

## Project Structure

```
voting_system/
├── app.py                  # Main Flask application (all routes, proxy, models)
├── config.py               # Config class (reads .env)
├── requirements.txt        # Python dependencies
├── setup.sh                # Setup script
├── .gitignore
├── instance/
│   └── voting.db           # SQLite database (auto-created, not in git)
├── static/                 # Served at /_s/ (NOT /static/ — reserved for UIDAI proxy)
│   └── images/             # Candidate photos
│       ├── stalin.jpg
│       ├── eps.jpg
│       ├── vijay.jpg
│       ├── seeman.jpg
│       └── annamalai.jpg
├── templates/
│   ├── base.html           # Site layout, header, flash messages
│   ├── index.html          # Landing page
│   ├── voter_login.html    # Email login form
│   ├── voter_aadhaar.html  # eAadhaar verification (iframe shell)
│   ├── voter_vote.html     # Candidate selection
│   ├── voter_success.html  # Vote confirmation
│   ├── admin_login.html    # Admin login
│   └── admin_dashboard.html # Admin stats and voter list
└── aadhaar_downloads/      # Captured eAadhaar files (not in git)
```

---

## Database Models

### `Voter`
| Column | Type | Description |
|---|---|---|
| `id` | Integer PK | Auto-increment |
| `email` | String(255) UNIQUE | Login identifier |
| `aadhaar_number` | String(12) | Captured after download (no unique constraint) |
| `has_voted` | Boolean | Whether vote has been cast |
| `voted_at` | DateTime | Timestamp of vote |
| `aadhaar_file_path` | String(500) | `__downloaded__` flag or file path |

### `Candidate`
| Column | Type | Description |
|---|---|---|
| `id` | Integer PK | Auto-increment |
| `name` | String(150) | Candidate full name |
| `party` | String(150) | Party name |
| `description` | Text | Short bio |
| `image_url` | String(500) | Path to photo (e.g. `/_s/images/stalin.jpg`) |

### `Vote`
| Column | Type | Description |
|---|---|---|
| `id` | Integer PK | Auto-increment |
| `voter_id` | FK → Voter | Who voted |
| `candidate_id` | FK → Candidate | Who they voted for |
| `voted_at` | DateTime | Timestamp |

### `Admin`
| Column | Type | Description |
|---|---|---|
| `id` | Integer PK | Auto-increment |
| `username` | String(80) UNIQUE | Admin username |
| `password_hash` | String(255) | Werkzeug password hash |

---

## Voter Flow

```
1. GET  /voter/login
        └─ Enter email address

2. POST /voter/login
        └─ Email stored in session
        └─ Voter row created if new
        └─ Redirect → /voter/aadhaar

3. GET  /voter/aadhaar
        └─ Full-screen iframe shell rendered
        └─ iframe src = /proxy/uidai/genricDownloadAadhaar
        └─ UIDAI portal loads inside iframe

4. User completes eAadhaar download on UIDAI portal

5. Download detected via one of two methods:
   a) Server-side: DownloadSuccess2.svg proxied through /proxy/uidai
                   → voter.aadhaar_file_path = '__downloaded__'
   b) Client-side: MutationObserver in injected JS detects success image
                   → postMessage({type:'aadhaar_dl', success:true}) to parent

6. Aadhaar number captured:
   - Input event listener captures 12-digit value as user types
   - postMessage({type:'aadhaar_uid', uid:'...'}) to parent
   - Parent POSTs to /voter/aadhaar/record-uid
   - voter.aadhaar_number saved to DB

7. Auto-proceed: parent calls /voter/aadhaar (POST)
        └─ Gate check: aadhaar_file_path == '__downloaded__'
        └─ session['voter_verified'] = True
        └─ Redirect → /voter/vote

8. GET  /voter/vote
        └─ Candidate list rendered

9. POST /voter/vote
        └─ Vote recorded, voter.has_voted = True
        └─ Redirect → /voter/success
```

---

## UIDAI Reverse Proxy

### Why a Proxy?

UIDAI sets `X-Frame-Options: DENY` and strict CSP headers, which prevent direct iframe embedding. A server-side reverse proxy strips those headers and rewrites URLs so the UIDAI SPA runs inside our iframe.

### Static URL Path Conflict

Flask is configured with `static_url_path='/_s'` instead of the default `/static`. This frees up `/static/<path>` to be caught by the UIDAI proxy catch-all route, allowing UIDAI's React SPA to load its chunk files (`/static/js/...`) through the proxy.

> **Important:** All local static files (images, CSS) must use `/_s/` prefix, not `/static/`.

### TLS Fingerprint Spoofing

UIDAI's WAF blocks requests with non-browser TLS fingerprints (e.g. plain `requests`, `urllib3`). `curl_cffi` with `impersonate="chrome120"` replicates Chrome's JA3 TLS fingerprint, bypassing the WAF.

### Per-User Proxy Sessions

Each voter gets a unique `curl_cffi.Session` keyed by a UUID stored in the Flask session (`_proxy_sid`). This ensures UIDAI cookie jars (auth tokens, CSRF tokens) are kept isolated per user.

```python
_proxy_sessions: dict = {}   # proxy_sid → curl_cffi.Session

def _get_proxy_session():
    sid = session.get('_proxy_sid') or str(uuid.uuid4())
    session['_proxy_sid'] = sid
    if sid not in _proxy_sessions:
        _proxy_sessions[sid] = req.Session(impersonate="chrome120")
    return _proxy_sessions[sid]
```

### Proxy Routes

| Route | Target | Purpose |
|---|---|---|
| `GET/POST /proxy/uidai/<path>` | `myaadhaar.uidai.gov.in` | Main UIDAI portal proxy |
| `GET/POST /proxy/tathya/<path>` | `tathya.uidai.gov.in` | Captcha / monitoring API proxy |
| `GET /static/<path>` | `myaadhaar.uidai.gov.in` | UIDAI React chunk files |
| `GET /resources/<path>` | `myaadhaar.uidai.gov.in` | UIDAI resources |
| `GET /api/<path>` | `myaadhaar.uidai.gov.in` | UIDAI API calls |
| `GET /remoteEntry.js` | `myaadhaar.uidai.gov.in` | Module federation entry (with stub fallback) |

### Headers Stripped

**Request** (not forwarded to UIDAI): `host`, `content-length`, `transfer-encoding`, `connection`, `cookie`

**Response** (not returned to browser): `x-frame-options`, `content-security-policy`, `content-security-policy-report-only`, `transfer-encoding`, `content-encoding`, `connection`, `strict-transport-security`

### HTML Rewriting (`_rewrite`)

When the proxy fetches an HTML page, it:
1. Replaces `https://myaadhaar.uidai.gov.in` → `/proxy/uidai` in all text
2. Replaces `https://tathya.uidai.gov.in` → `/proxy/tathya` in all text
3. Rewrites `<script src="/...">` → absolute UIDAI URL (so JS is fetched by the browser directly with real Chrome TLS, bypassing CDN WAF)
4. Rewrites `href/action/data-src="/..."` → `/proxy/uidai/...`
5. Injects the `_INTERCEPTOR` script immediately after `<head>`

### Bundle Cache

Hashed JS/CSS bundles (e.g. `main.76eb5f2c.js`) are cached in memory after the first fetch to avoid repeated WAF hits from the server:

```python
_bundle_cache: dict = {}   # path → {content, headers}
```

---

## Injected JavaScript Interceptor (`_INTERCEPTOR`)

Injected as the first `<script>` in the UIDAI HTML page, before React boots. Runs synchronously so it patches globals before any other code executes.

### What it does

| Step | Action |
|---|---|
| 1 | `history.replaceState` — strips `/proxy/uidai` prefix from `window.location` so React Router sees the correct path (e.g. `/genricDownloadAadhaar`) |
| 2 | Overrides `window.fetch` — rewrites root-relative API URLs through proxy |
| 3 | Overrides `XMLHttpRequest.prototype.open` — same for XHR |
| 4 | MutationObserver — auto-dismisses UIDAI error Alert dialogs caused by remoteEntry 503 |
| 5 | Overrides `HTMLImageElement.prototype.src` setter — captcha images routed through tathya proxy |
| 6 | Overrides `Element.prototype.setAttribute` — images through proxy, scripts direct to UIDAI |
| 7 | Overrides `document.createElement('script')` — dynamic webpack chunk loading goes direct to UIDAI |
| 8 | Overrides `HTMLFormElement.prototype.submit` — form actions rewritten through proxy |
| 9 | Overrides `window.open` — intercepts new-tab download attempts |
| 10a | `document.addEventListener('click', ...)` — suppresses download from anchors appended to DOM |
| 10b | Overrides `HTMLAnchorElement.prototype.click` — suppresses browser download popup from detached anchor `.click()` calls (UIDAI's blob download pattern) |
| 10c | Overrides `EventTarget.prototype.dispatchEvent` — suppresses `a.dispatchEvent(new MouseEvent('click'))` variant |
| 11 | `input` event listener — captures 12-digit Aadhaar number as user types |
| 11 | MutationObserver watches for `DownloadSuccess` SVG in DOM → fires `_onDownloadSuccess()` |
| 12 | Forces white background on `DOMContentLoaded` |

### URL Rewriting (`rw` function)

```
https://tathya.uidai.gov.in/...  →  /proxy/tathya/...
https://myaadhaar.uidai.gov.in/... →  /proxy/uidai/...
/root-relative/path              →  /proxy/uidai/root-relative/path
```

### Download Detection

```
DownloadSuccess2.svg appears in iframe DOM
        │
        ├── _capturedUid (from input listener) checked first
        ├── _scanForUid() scans DOM text + input values for 12-digit number
        │
        ├── postMessage({type:'aadhaar_uid', uid}) → parent → POST /voter/aadhaar/record-uid
        └── postMessage({type:'aadhaar_dl', success:true}) → parent → _proceed()
```

---

## Parent Page Logic (`voter_aadhaar.html`)

### Iframe Load States

1. **Loading** — spinner shown, 20s timeout
2. **Loaded** — spinner hidden; if `Proxy error` in body → fallback shown; if body empty after 8s → fallback shown
3. **Fallback** — link to open UIDAI directly in new tab + manual Continue button

### Download Detection (two methods)

**Method 1 — postMessage (instant)**
- Iframe JS sends `{type:'aadhaar_dl', success:true}` on download success
- Parent listener calls `_proceed()` immediately

**Method 2 — Server polling (fallback)**
- Polls `/voter/aadhaar/capture-status` every 2 seconds
- Server marks `captured=True` when `DownloadSuccess2.svg` is served through proxy
- On `captured:true` → calls `_proceed()`

### `_proceed()`

Shows success toast, disables Continue button, auto-submits the continue form after 1.5s.

---

## Key Routes

| Method | Route | Description |
|---|---|---|
| GET/POST | `/voter/login` | Email login |
| GET/POST | `/voter/aadhaar` | eAadhaar verification shell + gate |
| POST | `/voter/aadhaar/record-uid` | Stores captured Aadhaar number from postMessage |
| GET | `/voter/aadhaar/capture-status` | Polling endpoint — returns `captured` status |
| GET | `/voter/aadhaar/reset-proxy` | Clears proxy session (forces fresh UIDAI session) |
| GET/POST | `/voter/vote` | Candidate selection and vote submission |
| GET | `/voter/success` | Vote confirmation |
| GET/POST | `/admin/login` | Admin login |
| GET | `/admin/dashboard` | Stats, voter list, vote counts |
| GET/POST | `/proxy/uidai/<path>` | UIDAI reverse proxy |
| GET/POST | `/proxy/tathya/<path>` | Tathya (captcha) reverse proxy |

---

## Admin Dashboard

- Total voters registered
- Votes cast + turnout percentage
- Per-candidate vote counts and percentage bars
- Recent 20 votes (email, masked Aadhaar, candidate, timestamp)
- Full voter table (email, masked Aadhaar, file captured flag, vote status)

Default credentials (seeded on first run):
- Username: `admin`
- Password: `admin123`

---

## Seeded Candidates

| Name | Party |
|---|---|
| MK Stalin | DMK |
| Edappadi K. Palaniswami | AIADMK |
| Thalapathy Vijay | TVK |
| Seeman | NTK |
| K. Annamalai | BJP Tamil Nadu |

---

## Configuration (`.env`)

```env
SECRET_KEY=your-secret-key-here
```

Optional mail settings (legacy, not used in current flow):
```env
MAIL_SERVER=smtp.gmail.com
MAIL_PORT=587
MAIL_USE_TLS=true
MAIL_USERNAME=you@gmail.com
MAIL_PASSWORD=your-app-password
```

---

## Logging

All proxy traffic is logged to `proxy.log` (file) and stdout at DEBUG level.

Key log prefixes:

| Prefix | Meaning |
|---|---|
| `[PROXY]` | Main UIDAI proxy requests/responses |
| `[TATHYA]` | Tathya captcha proxy |
| `[PROXY-ROOT]` | Catch-all UIDAI chunk proxy |
| `[CAPTURE]` | DownloadSuccess SVG detected — download confirmed |
| `[UID]` | Aadhaar number stored for voter |
| `[STATUS]` | capture-status poll result |
| `[AADHAAR]` | voter_aadhaar route debug |

---

## Installation (Windows)

```cmd
git clone https://github.com/sudhan247/voting_system.git
cd voting_system
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
echo SECRET_KEY=change-me > .env
python app.py
```

Open: `http://127.0.0.1:5000`

---

## Known Limitations

- **eAadhaar PDF not stored server-side** — the actual PDF is downloaded directly browser→UIDAI (UIDAI's download API uses client-side form POST with encrypted params). Only a `__downloaded__` flag and the Aadhaar number are stored.
- **In-memory proxy sessions** — `_proxy_sessions` dict is lost on server restart, requiring users to start their UIDAI session fresh.
- **SQLite** — single-file DB, not suitable for multi-process production deployments.
