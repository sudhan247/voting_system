import os
import uuid
import logging
from datetime import datetime
from functools import wraps

import re
from curl_cffi import requests as req
from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, Response)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

from config import Config

app = Flask(__name__, static_url_path='/_s')
app.config.from_object(Config)

_LOG_FILE = os.path.join(os.path.dirname(__file__), 'proxy.log')
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%H:%M:%S',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(_LOG_FILE, mode='a', encoding='utf-8'),
    ],
)
app.logger.setLevel(logging.DEBUG)
logging.getLogger('werkzeug').setLevel(logging.INFO)

db = SQLAlchemy(app)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class Voter(db.Model):
    __tablename__ = 'voter'
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    aadhaar_number = db.Column(db.String(12), nullable=True)  # filled after download
    has_voted = db.Column(db.Boolean, default=False, nullable=False)
    voted_at = db.Column(db.DateTime, nullable=True)
    aadhaar_file_path = db.Column(db.String(500), nullable=True)
    votes = db.relationship('Vote', backref='voter', lazy=True)

    def __repr__(self):
        return f'<Voter {self.email}>'


class Candidate(db.Model):
    __tablename__ = 'candidate'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=True)
    party = db.Column(db.String(150), nullable=True)
    image_url = db.Column(db.String(500), nullable=True)
    votes = db.relationship('Vote', backref='candidate', lazy=True)

    def __repr__(self):
        return f'<Candidate {self.name}>'


class Vote(db.Model):
    __tablename__ = 'vote'
    id = db.Column(db.Integer, primary_key=True)
    voter_id = db.Column(db.Integer, db.ForeignKey('voter.id'), nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey('candidate.id'), nullable=False)
    voted_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f'<Vote voter={self.voter_id} candidate={self.candidate_id}>'


class Admin(db.Model):
    __tablename__ = 'admin'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f'<Admin {self.username}>'


# ---------------------------------------------------------------------------
# Auth decorators
# ---------------------------------------------------------------------------

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('admin_logged_in'):
            flash('Please log in as admin to access this page.', 'error')
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated


def voter_verified_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('voter_verified'):
            flash('Please verify your identity first.', 'error')
            return redirect(url_for('voter_login'))
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def mask_aadhaar(aadhaar):
    """Return XXXX-XXXX-1234 style masked Aadhaar."""
    digits = str(aadhaar).replace(' ', '').replace('-', '')
    if len(digits) == 12:
        return f'XXXX-XXXX-{digits[-4:]}'
    return 'XXXX-XXXX-XXXX'


def _extract_aadhaar_from_body(body: bytes, content_type: str) -> str | None:
    """Try to pull a 12-digit Aadhaar UID out of a JSON or form-encoded request body."""
    import json as _json
    text = body.decode('utf-8', errors='replace')
    # Try JSON first
    if 'json' in content_type or text.lstrip().startswith('{'):
        try:
            data = _json.loads(text)
            for key in ('uid', 'aadhaarNumber', 'aadhaar', 'adhaarNumber', 'uidNumber'):
                val = str(data.get(key, '')).replace(' ', '').replace('-', '')
                if val.isdigit() and len(val) == 12:
                    return val
        except Exception:
            pass
    # Fallback: scan for any 12-digit run in the body
    m = re.search(r'\b(\d{12})\b', text)
    if m:
        return m.group(1)
    return None


def _capture_aadhaar_file(content: bytes, ctype: str, email: str, aadhaar: str) -> str | None:
    """
    Save the downloaded eAadhaar blob to disk and record the path on the Voter row.
    Returns the saved file path, or None if content doesn't look like a real file.
    """
    if not content or len(content) < 100:
        return None

    if 'pdf' in ctype:
        ext = 'pdf'
    elif 'zip' in ctype or 'octet-stream' in ctype:
        ext = 'zip'
    else:
        return None

    filename = f'{uuid.uuid4().hex}.{ext}'
    filepath = os.path.join(AADHAAR_DOWNLOAD_DIR, filename)

    with open(filepath, 'wb') as f:
        f.write(content)

    voter = Voter.query.filter_by(email=email).first()
    if voter:
        voter.aadhaar_file_path = filepath
        if aadhaar and not voter.aadhaar_number:
            voter.aadhaar_number = aadhaar
        db.session.commit()

    app.logger.info('[CAPTURE] Saved eAadhaar for %s (uid=%s) → %s (%d bytes)',
                    email, mask_aadhaar(aadhaar) if aadhaar else '?', filename, len(content))
    return filepath


# ---------------------------------------------------------------------------
# Routes — Landing
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    return render_template('index.html')


# ---------------------------------------------------------------------------
# Full reverse proxy for UIDAI — strips X-Frame-Options, rewrites URLs,
# maintains per-user cookie sessions so UIDAI auth state is preserved
# ---------------------------------------------------------------------------

UIDAI_ORIGIN  = 'https://myaadhaar.uidai.gov.in'
TATHYA_ORIGIN = 'https://tathya.uidai.gov.in'   # captcha / audio-captcha API
PROXY_PREFIX  = '/proxy/uidai'
TATHYA_PREFIX = '/proxy/tathya'

# Folder where captured eAadhaar files are stored (outside static/ — not web-accessible)
AADHAAR_DOWNLOAD_DIR = os.path.join(os.path.dirname(__file__), 'aadhaar_downloads')
os.makedirs(AADHAAR_DOWNLOAD_DIR, exist_ok=True)

# Proxy paths that carry the actual eAadhaar file in the response body
_AADHAAR_DL_PATHS = (
    '/downloadAadhaarService/api/aadhaar/download',
    '/downloadAadhaarService/api/ext/oauth/aadhaar/download',
    '/oauth/downloadOfflineEkyc',
)

_STRIP_REQ  = {'host', 'content-length', 'transfer-encoding', 'connection', 'cookie'}
_STRIP_RESP = {
    'x-frame-options', 'content-security-policy',
    'content-security-policy-report-only',
    'transfer-encoding', 'content-encoding',
    'connection', 'strict-transport-security',
}

# In-memory store: proxy_sid → curl_cffi Session (cookie jar + TLS fingerprint lives here)
_proxy_sessions: dict = {}

# Cache for static JS/CSS bundles (keyed by path) so we only fetch them once
# and don't hammer UIDAI's CDN which rate-limits/503s repeated fetches
_bundle_cache: dict = {}


def _get_proxy_session() -> req.Session:
    sid = session.get('_proxy_sid')
    if not sid:
        sid = str(uuid.uuid4())
        session['_proxy_sid'] = sid
    if sid not in _proxy_sessions:
        # impersonate="chrome120" spoofs the real Chrome TLS/JA3 fingerprint,
        # which bypasses UIDAI's WAF that blocks plain requests/urllib3 fingerprints
        s = req.Session(impersonate="chrome120")
        _proxy_sessions[sid] = s
    return _proxy_sessions[sid]


# Injected as the FIRST script (before deferred React bundle) so it runs before
# React Router reads window.location. Does three things:
#   1. Strips /proxy/uidai prefix from the perceived URL so React Router routes correctly
#   2. Intercepts fetch so root-relative API calls go through our proxy
#   3. Intercepts XHR for the same reason
_INTERCEPTOR = """<script>
(function(){
  var P='""" + PROXY_PREFIX + """';

  /* 1. Fix React Router path — must run before React boots */
  if(window.location.pathname.indexOf(P)===0){
    var clean=window.location.pathname.slice(P.length)||'/';
    try{history.replaceState(null,'',clean+window.location.search+window.location.hash);}catch(e){}
  }

  /* 2+3. Intercept fetch & XHR so root-relative API calls route through proxy */
  var T='/proxy/tathya';
  function rw(u){
    if(typeof u!=='string') return u;
    if(u.indexOf('https://tathya.uidai.gov.in')===0)
      return T+u.slice('https://tathya.uidai.gov.in'.length);
    if(u.indexOf('https://myaadhaar.uidai.gov.in')===0)
      return P+u.slice('https://myaadhaar.uidai.gov.in'.length);
    if(u.charAt(0)==='/'&&u.charAt(1)!=='/'&&u.indexOf(P)!==0&&u.indexOf(T)!==0)
      return P+u;
    return u;
  }

  /* Download detection — notify parent frame on success/failure */
  var _DL=[
    '/downloadAadhaarService/api/aadhaar/download',
    '/downloadAadhaarService/api/ext/oauth/aadhaar/download',
    '/oauth/downloadOfflineEkyc'
  ];
  function _isDL(u){ return _DL.some(function(p){return String(u).indexOf(p)!==-1;}); }
  function _notify(ok,status){
    try{ window.parent.postMessage({type:'aadhaar_dl',success:ok,status:status||0},'*'); }catch(e){}
  }

  var _f=window.fetch;
  window.fetch=function(u,o){
    var p=_f.call(this,rw(u),o);
    if(_isDL(u)){
      p.then(function(r){ _notify(r.ok, r.status); }).catch(function(){ _notify(false,0); });
    }
    return p;
  };
  var _o=XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open=function(m,u){
    if(_isDL(u)){
      this.addEventListener('load',function(){ _notify(this.status>=200&&this.status<300,this.status); });
      this.addEventListener('error',function(){ _notify(false,0); });
    }
    return _o.apply(this,[m,rw(u)].concat([].slice.call(arguments,2)));
  };

  /* 4. Auto-dismiss UIDAI's error Alert dialogs caused by remoteEntry.js 503 */
  var _badPhrases=["Cannot read properties","backend server","remoteEntry","undefined"];
  function _killAlerts(root){
    (root||document).querySelectorAll('[class*="alert"],[class*="Alert"],[class*="modal"],[class*="Modal"],[role="alertdialog"],[role="dialog"]').forEach(function(el){
      var txt=el.innerText||'';
      if(_badPhrases.some(function(p){return txt.indexOf(p)!==-1;})){
        el.style.display='none';
      }
    });
  }
  var _obs=new MutationObserver(function(ms){
    ms.forEach(function(m){
      m.addedNodes.forEach(function(n){if(n.nodeType===1){_killAlerts(n);}});
    });
    _killAlerts();
  });
  document.addEventListener('DOMContentLoaded',function(){
    _obs.observe(document.body,{childList:true,subtree:true});
    _killAlerts();
  });

  /* 5. Intercept img.src so captcha/image API calls go through proxy */
  var _imgDesc=Object.getOwnPropertyDescriptor(HTMLImageElement.prototype,'src');
  if(_imgDesc){
    Object.defineProperty(HTMLImageElement.prototype,'src',{
      get:_imgDesc.get,
      set:function(v){_imgDesc.set.call(this,rw(v));},
      configurable:true
    });
  }

  /* 6. Intercept setAttribute — images go through proxy, scripts go direct to UIDAI */
  var _UIDAI_ORIGIN='https://myaadhaar.uidai.gov.in';
  function rwScript(v){
    // root-relative script path → absolute UIDAI (browser fetches directly, passes CDN WAF)
    if(typeof v==='string'&&v.charAt(0)==='/'&&v.charAt(1)!=='/'&&v.indexOf(P)!==0&&v.indexOf(T)!==0)
      return _UIDAI_ORIGIN+v;
    return v;
  }
  var _sa=Element.prototype.setAttribute;
  Element.prototype.setAttribute=function(name,val){
    if(name==='src'){
      if(this.tagName==='IMG') val=rw(val);
      else if(this.tagName==='SCRIPT') val=rwScript(val);
    }
    return _sa.call(this,name,val);
  };

  /* 7. Intercept dynamic <script> injection (webpack chunk loading) — direct to UIDAI */
  var _ce=document.createElement.bind(document);
  document.createElement=function(tag){
    var el=_ce(tag);
    if(tag&&tag.toLowerCase()==='script'){
      var _ss=Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype,'src');
      if(_ss){Object.defineProperty(el,'src',{
        get:function(){return _ss.get.call(this);},
        set:function(v){_ss.set.call(this,rwScript(v));},
        configurable:true
      });}
    }
    return el;
  };

  /* 8. Intercept form.submit() — UIDAI may POST to download URL via a hidden form */
  var _fs=HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit=function(){
    var action=this.action||'';
    // Rewrite form action through proxy
    if(action.indexOf('https://myaadhaar.uidai.gov.in')===0)
      this.action=P+action.slice('https://myaadhaar.uidai.gov.in'.length);
    else if(action.indexOf('https://tathya.uidai.gov.in')===0)
      this.action=T+action.slice('https://tathya.uidai.gov.in'.length);
    // If this is a download form, intercept via fetch instead so we can capture
    if(_isDL(this.action||action)){
      var fd=new FormData(this);
      fetch(rw(this.action||action),{method:this.method||'POST',body:fd})
        .then(function(r){ _notify(r.ok,r.status); })
        .catch(function(){ _notify(false,0); });
      return; // suppress native form submit (no browser navigation)
    }
    return _fs.call(this);
  };

  /* 9. Intercept window.open — UIDAI may open a download URL in a new tab */
  var _wo=window.open;
  window.open=function(url,target,features){
    if(typeof url==='string'&&_isDL(url)){
      // Fetch through proxy instead of opening new tab
      fetch(rw(url)).then(function(r){ _notify(r.ok,r.status); }).catch(function(){ _notify(false,0); });
      return null;
    }
    return _wo.call(this,url,target,features);
  };

  /* 10a. Intercept <a href download> clicks that bubble to document */
  document.addEventListener('click',function(e){
    var a=e.target.closest('a[href]');
    if(!a) return;
    var href=a.getAttribute('href')||'';
    if(_isDL(href)||a.hasAttribute('download')){
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  },true);

  /* 10b. Override HTMLAnchorElement.prototype.click — catches programmatic .click()
          on detached elements (most common pattern UIDAI uses for blob downloads) */
  var _origAClick = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function(){
    var href = this.getAttribute('href') || '';
    if(this.hasAttribute('download') || _isDL(href)){
      /* Suppress the browser save-dialog — success is already detected via SVG observer */
      return;
    }
    return _origAClick.call(this);
  };

  /* 10c. Override dispatchEvent on anchors to catch MouseEvent('click') variant */
  var _origDE = EventTarget.prototype.dispatchEvent;
  EventTarget.prototype.dispatchEvent = function(ev){
    if(this instanceof HTMLAnchorElement && ev && ev.type==='click'){
      var href = this.getAttribute('href')||'';
      if(this.hasAttribute('download')||_isDL(href)) return true;
    }
    return _origDE.call(this,ev);
  };

  /* 11. Capture Aadhaar UID from input field as user types, and scan DOM on success */
  var _capturedUid = '';

  // Listen for any 12-digit number typed into any input field (Aadhaar entry step)
  document.addEventListener('input', function(e){
    var v = (e.target && e.target.value ? e.target.value : '').replace(/[\s\-]/g,'');
    if(/^\d{12}$/.test(v)) _capturedUid = v;
  }, true);

  function _scanForUid(){
    // First try DOM text (success page may show partial aadhaar)
    var text = document.body ? document.body.innerText : '';
    var m = text.match(/\b(\d{4}[\s\-]?\d{4}[\s\-]?\d{4})\b/);
    if(m) return m[1].replace(/[\s\-]/g,'');
    // Also scan all visible input values
    var inputs = document.querySelectorAll('input');
    for(var i=0;i<inputs.length;i++){
      var v=(inputs[i].value||'').replace(/[\s\-]/g,'');
      if(/^\d{12}$/.test(v)) return v;
    }
    return null;
  }

  function _onDownloadSuccess(){
    var uid = _capturedUid || _scanForUid();
    _notify(true, 200);
    // Also send UID to parent so Flask can store it
    try{
      window.parent.postMessage({type:'aadhaar_uid', uid: uid||''},'*');
    }catch(e){}
  }

  // Watch for DownloadSuccess image appearing in DOM
  var _dlObserver = new MutationObserver(function(){
    var imgs = document.querySelectorAll('img[src*="DownloadSuccess"]');
    if(imgs.length > 0){
      _dlObserver.disconnect();
      // Give React a moment to render the Aadhaar number text
      setTimeout(_onDownloadSuccess, 600);
    }
  });
  document.addEventListener('DOMContentLoaded', function(){
    if(document.body) _dlObserver.observe(document.body,{childList:true,subtree:true});
  });

  /* 12. Force white background once DOM is ready */
  document.addEventListener('DOMContentLoaded',function(){
    document.documentElement.style.background='#fff';
    document.body.style.background='#fff';
  });
})();
</script>"""

# Regex: match root-relative <script src="/..."> — we rewrite these to ABSOLUTE UIDAI
# URLs so the browser fetches JS directly from UIDAI's CDN (real Chrome TLS = no WAF block).
_SCRIPT_SRC = re.compile(
    r"""(<script\b[^>]*?\s+src=["\'])(/(?![/"'])[^"\']*)(["\'"])""",
    re.IGNORECASE | re.DOTALL,
)

# Regex: match src/href/action/data-src with root-relative values (/foo, not //foo)
# Used for everything OTHER than <script src> (images, links, forms, etc.)
_ROOT_REL = re.compile(
    r"""((?:href|action|data-src)=["\'])(/(?![/"'])(?!""" + PROXY_PREFIX[1:] + r""")[^"']*)"""
)


def _rewrite(content: bytes, ctype: str) -> bytes:
    """Rewrite UIDAI/Tathya URLs so everything routes through our proxy."""
    if not any(t in ctype for t in ('html', 'javascript', 'css', 'json', 'text')):
        return content
    try:
        text = content.decode('utf-8', errors='replace')

        # 1a. Absolute UIDAI origin → proxy prefix
        text = text.replace(UIDAI_ORIGIN, PROXY_PREFIX)
        text = text.replace(
            UIDAI_ORIGIN.replace('/', '\\/'),
            PROXY_PREFIX.replace('/', '\\/')
        )

        # 1b. Tathya origin (captcha API) → tathya proxy prefix
        text = text.replace(TATHYA_ORIGIN, TATHYA_PREFIX)
        text = text.replace(
            TATHYA_ORIGIN.replace('/', '\\/'),
            TATHYA_PREFIX.replace('/', '\\/')
        )

        if 'html' in ctype:
            # 2a. <script src="/..."> → absolute UIDAI URL so browser fetches JS
            #     directly (real Chrome TLS fingerprint → passes CDN WAF)
            text = _SCRIPT_SRC.sub(
                lambda m: m.group(1) + UIDAI_ORIGIN + m.group(2) + m.group(3), text
            )

            # 2b. Other root-relative attributes (href/action/data-src) → proxy
            text = _ROOT_REL.sub(lambda m: m.group(1) + PROXY_PREFIX + m.group(2), text)

            # 3. Inject fetch/XHR interceptor right after <head>
            text = text.replace('<head>', '<head>' + _INTERCEPTOR, 1)

        return text.encode('utf-8')
    except Exception:
        return content


@app.route('/voter/aadhaar/record-uid', methods=['POST'])
def record_aadhaar_uid():
    """Called by parent page when iframe postMessages the Aadhaar UID after download."""
    email = session.get('voter_email')
    if not email:
        return {'ok': False, 'reason': 'no_session'}
    uid = (request.json or {}).get('uid', '').replace(' ', '').replace('-', '')
    if uid and uid.isdigit() and len(uid) == 12:
        voter = Voter.query.filter_by(email=email).first()
        if voter and not voter.aadhaar_number:
            try:
                voter.aadhaar_number = uid
                db.session.commit()
                app.logger.info('[UID] Stored Aadhaar %s for %s', mask_aadhaar(uid), email)
            except Exception as e:
                db.session.rollback()
                app.logger.warning('[UID] Could not store Aadhaar for %s: %s', email, e)
    return {'ok': True}


@app.route('/voter/aadhaar/capture-status')
def aadhaar_capture_status():
    """Polled by the parent page to check if eAadhaar file was captured server-side."""
    email = session.get('voter_email')
    if not email:
        return {'captured': False, 'reason': 'no_session'}
    voter = Voter.query.filter_by(email=email).first()
    if not voter:
        return {'captured': False, 'reason': 'no_voter'}
    captured = bool(
        voter.aadhaar_file_path and (
            voter.aadhaar_file_path == '__downloaded__'
            or os.path.exists(voter.aadhaar_file_path)
        )
    )
    app.logger.debug('[STATUS] capture-status for %s → captured=%s file=%s',
                     email, captured, voter.aadhaar_file_path)
    return {'captured': captured, 'aadhaar_masked': mask_aadhaar(voter.aadhaar_number) if voter.aadhaar_number else None}


@app.route('/voter/aadhaar/reset-proxy')
def reset_proxy_session():
    """Clear this user's proxy session so a fresh one is created on next request."""
    sid = session.pop('_proxy_sid', None)
    if sid:
        _proxy_sessions.pop(sid, None)
    return redirect(url_for('voter_aadhaar'))


# Serve a safe stub when remoteEntry.js is unavailable (UIDAI's MF service returns 503).
# Without this, the SPA crashes trying to access undefined.config.
_REMOTE_ENTRY_STUB = b"""
(function(){
  var _stub={config:{},get:function(){return Promise.resolve(function(){return{};});},init:function(){}};
  if(typeof window.__webpack_require__!=='undefined'&&window.__webpack_require__.S){
    try{window.__webpack_require__.S.default=window.__webpack_require__.S.default||{};}catch(e){}
  }
  window.__remoteEntry__=_stub;
})();
"""

@app.route('/remoteEntry.js', methods=['GET'])
def remote_entry_stub():
    """Proxy remoteEntry.js; fall back to stub if UIDAI returns an error."""
    proxy_sess = _get_proxy_session()
    fwd = {'Host':'myaadhaar.uidai.gov.in','Origin':UIDAI_ORIGIN,'Referer':UIDAI_ORIGIN+'/'}
    try:
        r = proxy_sess.get(UIDAI_ORIGIN+'/remoteEntry.js', headers=fwd, timeout=8)
        if r.status_code == 200 and r.content:
            return Response(r.content, 200, content_type='application/javascript')
    except Exception:
        pass
    return Response(_REMOTE_ENTRY_STUB, 200, content_type='application/javascript')


# Catch-all routes for UIDAI chunk files that the SPA injects as <script>/<link> tags.
# These hit root-relative paths (/static/..., /resources/..., /api/...) which our
# fetch interceptor cannot catch — so we handle them as Flask routes directly.
@app.route('/static/<path:path>',    methods=['GET'])
@app.route('/resources/<path:path>', methods=['GET'])
@app.route('/api/<path:path>',       methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'])
def proxy_uidai_root(path=''):
    full_path = request.path   # e.g. /static/js/3929...chunk.js
    qs = request.query_string.decode()
    url = UIDAI_ORIGIN + full_path + ('?' + qs if qs else '')
    proxy_sess = _get_proxy_session()
    fwd = {k: v for k, v in request.headers if k.lower() not in _STRIP_REQ}
    fwd['Host']    = 'myaadhaar.uidai.gov.in'
    fwd['Origin']  = UIDAI_ORIGIN
    fwd['Referer'] = UIDAI_ORIGIN + '/'
    app.logger.debug('[PROXY-ROOT] → %s %s', request.method, url)
    try:
        upstream = proxy_sess.request(
            method=request.method, url=url, headers=fwd,
            data=request.get_data(), allow_redirects=True, timeout=20,
        )
    except req.exceptions.RequestException as e:
        app.logger.error('[PROXY-ROOT] ✗ %s', e)
        return Response(f'Proxy error: {e}', 502)
    ctype   = upstream.headers.get('Content-Type', '')
    content = _rewrite(upstream.content, ctype)
    resp_headers = {k: v for k, v in upstream.headers.items()
                    if k.lower() not in _STRIP_RESP}
    resp_headers['Content-Length'] = str(len(content))
    app.logger.debug('[PROXY-ROOT] ← %s  %d bytes  %s', upstream.status_code, len(content), url)
    return Response(content, status=upstream.status_code, headers=resp_headers)


@app.route(TATHYA_PREFIX,                      defaults={'path': ''},
           methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'])
@app.route(TATHYA_PREFIX + '/<path:path>',
           methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'])
def proxy_tathya(path=''):
    proxy_sess = _get_proxy_session()

    url = f'{TATHYA_ORIGIN}/{path}'
    if request.query_string:
        url += '?' + request.query_string.decode('utf-8', errors='replace')

    fwd = {k: v for k, v in request.headers if k.lower() not in _STRIP_REQ}
    fwd['Host']    = 'tathya.uidai.gov.in'
    fwd['Origin']  = TATHYA_ORIGIN
    fwd['Referer'] = UIDAI_ORIGIN + '/'

    tathya_body = request.get_data()
    app.logger.debug(
        '[TATHYA] ━━━ %s %s\n'
        '          req-headers: %s\n'
        '          req-body   : %s',
        request.method, url, dict(fwd),
        tathya_body[:300].decode('utf-8', errors='replace') if tathya_body else '(empty)',
    )
    try:
        upstream = proxy_sess.request(
            method=request.method,
            url=url,
            headers=fwd,
            data=request.get_data(),
            allow_redirects=True,
            timeout=20,
        )
    except Exception as e:
        app.logger.error('[TATHYA] ✗ %s', e)
        return Response(f'Proxy error: {e}', 502)

    ctype   = upstream.headers.get('Content-Type', '')
    content = _rewrite(upstream.content, ctype)

    resp_headers = {k: v for k, v in upstream.headers.items()
                    if k.lower() not in _STRIP_RESP}
    resp_headers['Content-Length'] = str(len(content))
    resp_headers['Access-Control-Allow-Origin'] = '*'
    resp_headers['Access-Control-Allow-Headers'] = '*'

    app.logger.debug(
        '[TATHYA] ← %s  %s  %d bytes\n'
        '          resp-headers: %s\n'
        '          body-preview: %s',
        upstream.status_code, ctype, len(content),
        dict(upstream.headers),
        upstream.content[:300].decode('utf-8', errors='replace'),
    )
    return Response(content, status=upstream.status_code, headers=resp_headers)


def _is_static_bundle(path):
    """Return True for hashed JS/CSS bundles that can be safely cached."""
    return bool(re.search(r'\.[0-9a-f]{8,}\.(js|css)$', path))


def _fetch_with_retry(proxy_sess, method, url, fwd, data, timeout=20):
    """
    Fetch via proxy_sess.  If we get a 503 with empty body (WAF block on
    forwarded Sec-Fetch-* / browser headers), retry with minimal clean headers
    so curl_cffi's Chrome TLS fingerprint alone does the talking.
    """
    upstream = proxy_sess.request(
        method=method, url=url, headers=fwd,
        data=data, allow_redirects=True, timeout=timeout,
    )
    if upstream.status_code == 503 and not upstream.content:
        app.logger.warning('[PROXY] 503+empty → retrying %s with clean headers', url)
        clean = {
            'Host':    fwd.get('Host', ''),
            'Referer': fwd.get('Referer', UIDAI_ORIGIN + '/'),
            'Origin':  fwd.get('Origin', UIDAI_ORIGIN),
        }
        upstream = proxy_sess.request(
            method=method, url=url, headers=clean,
            data=data, allow_redirects=True, timeout=timeout,
        )
    return upstream


@app.route(PROXY_PREFIX,                      defaults={'path': ''},
           methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'])
@app.route(PROXY_PREFIX + '/<path:path>',
           methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH'])
def proxy_uidai(path=''):
    proxy_sess = _get_proxy_session()

    url = f'{UIDAI_ORIGIN}/{path}'
    if request.query_string:
        url += '?' + request.query_string.decode('utf-8', errors='replace')

    # Serve from bundle cache for hashed static assets — avoids repeated WAF hits
    cache_key = path + ('?' + request.query_string.decode() if request.query_string else '')
    if request.method == 'GET' and _is_static_bundle(path) and cache_key in _bundle_cache:
        app.logger.debug('[PROXY] cache hit for %s', path)
        cached = _bundle_cache[cache_key]
        return Response(cached['content'], 200, headers=cached['headers'])

    # Forward headers, spoof Origin/Referer so UIDAI thinks request is same-origin
    fwd = {k: v for k, v in request.headers if k.lower() not in _STRIP_REQ}
    fwd['Host']    = 'myaadhaar.uidai.gov.in'
    fwd['Origin']  = UIDAI_ORIGIN
    fwd['Referer'] = UIDAI_ORIGIN + '/'

    req_body = request.get_data()
    app.logger.debug(
        '[PROXY] ━━━ %s %s\n'
        '         req-headers : %s\n'
        '         req-body    : %s',
        request.method, url,
        dict(fwd),
        req_body[:300].decode('utf-8', errors='replace') if req_body else '(empty)',
    )

    try:
        upstream = _fetch_with_retry(
            proxy_sess, request.method, url, fwd, req_body
        )
    except Exception as e:
        app.logger.error('[PROXY] ✗ network error for %s: %s', url, e)
        if path.rstrip('/') == 'remoteEntry.js':
            return Response(_REMOTE_ENTRY_STUB, 200, content_type='application/javascript')
        return Response(f'Proxy error: {e}', status=502, content_type='text/plain')

    # Serve stub for remoteEntry.js when UIDAI returns non-200 (503 etc.)
    if path.rstrip('/') == 'remoteEntry.js' and upstream.status_code != 200:
        app.logger.warning('[PROXY] remoteEntry.js returned %s — serving stub', upstream.status_code)
        return Response(_REMOTE_ENTRY_STUB, 200, content_type='application/javascript')

    ctype   = upstream.headers.get('Content-Type', '')
    content = _rewrite(upstream.content, ctype)

    app.logger.debug(
        '[PROXY] ← %s  %s  %d bytes  %s\n'
        '         resp-headers: %s\n'
        '         body-preview: %s',
        upstream.status_code, ctype, len(content), url,
        dict(upstream.headers),
        upstream.content[:500].decode('utf-8', errors='replace'),
    )

    # Detect successful eAadhaar download via UIDAI's success SVG asset.
    # The React app only loads DownloadSuccess2*.svg after a confirmed successful download.
    # This is more reliable than trying to intercept the encrypted download API call.
    _is_success_svg = (
        upstream.status_code == 200
        and 'DownloadSuccess' in path
        and 'svg' in ctype
    )
    if _is_success_svg:
        email = session.get('voter_email')
        if email:
            voter = Voter.query.filter_by(email=email).first()
            if voter and not voter.aadhaar_file_path:
                voter.aadhaar_file_path = '__downloaded__'
                db.session.commit()
                app.logger.info('[CAPTURE] DownloadSuccess SVG detected — marking download confirmed for %s', email)

    resp_headers = {k: v for k, v in upstream.headers.items()
                    if k.lower() not in _STRIP_RESP}
    resp_headers['Content-Length'] = str(len(content))
    if 'text' in ctype or 'javascript' in ctype:
        resp_headers['Content-Type'] = ctype.split(';')[0].strip() + '; charset=utf-8'

    # Cache successful hashed bundles indefinitely (hash changes when content changes)
    if request.method == 'GET' and _is_static_bundle(path) and upstream.status_code == 200:
        _bundle_cache[cache_key] = {'content': content, 'headers': dict(resp_headers)}
        app.logger.debug('[PROXY] cached bundle %s (%d bytes)', path, len(content))

    return Response(content, status=upstream.status_code, headers=resp_headers)


# ---------------------------------------------------------------------------
# Routes — Admin
# ---------------------------------------------------------------------------

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if session.get('admin_logged_in'):
        return redirect(url_for('admin_dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        admin = Admin.query.filter_by(username=username).first()
        if admin and admin.check_password(password):
            session['admin_logged_in'] = True
            session['admin_username'] = admin.username
            flash('Welcome back, {}!'.format(admin.username), 'success')
            return redirect(url_for('admin_dashboard'))
        else:
            flash('Invalid username or password.', 'error')

    return render_template('admin_login.html')


@app.route('/admin/logout')
def admin_logout():
    session.pop('admin_logged_in', None)
    session.pop('admin_username', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))


@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    total_voters = Voter.query.count()
    votes_cast = Voter.query.filter_by(has_voted=True).count()
    turnout = round((votes_cast / total_voters * 100), 1) if total_voters > 0 else 0.0
    candidates = Candidate.query.all()
    total_votes = Vote.query.count()

    candidate_stats = []
    for c in candidates:
        count = Vote.query.filter_by(candidate_id=c.id).count()
        pct = round((count / total_votes * 100), 1) if total_votes > 0 else 0.0
        candidate_stats.append({'candidate': c, 'votes': count, 'percentage': pct})

    # Sort descending by votes
    candidate_stats.sort(key=lambda x: x['votes'], reverse=True)

    # Recent votes (last 20)
    recent_votes = (
        db.session.query(Vote, Voter, Candidate)
        .join(Voter, Vote.voter_id == Voter.id)
        .join(Candidate, Vote.candidate_id == Candidate.id)
        .order_by(Vote.voted_at.desc())
        .limit(20)
        .all()
    )

    recent_votes_data = [
        {
            'email': voter.email,
            'masked_aadhaar': mask_aadhaar(voter.aadhaar_number) if voter.aadhaar_number else '—',
            'candidate_name': candidate.name,
            'voted_at': vote.voted_at,
        }
        for vote, voter, candidate in recent_votes
    ]

    all_voters = Voter.query.order_by(Voter.id.desc()).all()

    return render_template(
        'admin_dashboard.html',
        total_voters=total_voters,
        votes_cast=votes_cast,
        turnout=turnout,
        num_candidates=len(candidates),
        candidate_stats=candidate_stats,
        recent_votes=recent_votes_data,
        all_voters=all_voters,
        mask_aadhaar=mask_aadhaar,
    )


# ---------------------------------------------------------------------------
# Routes — Voter
# ---------------------------------------------------------------------------

@app.route('/voter/login', methods=['GET', 'POST'])
def voter_login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()

        if not email or '@' not in email:
            flash('Please enter a valid email address.', 'error')
            return render_template('voter_login.html')

        voter = Voter.query.filter_by(email=email).first()

        if voter and voter.has_voted:
            flash('You have already cast your vote. Each voter may only vote once.', 'error')
            return render_template('voter_login.html')

        if voter is None:
            voter = Voter(email=email)
            db.session.add(voter)
            db.session.commit()

        session['voter_email'] = email
        return redirect(url_for('voter_aadhaar'))

    return render_template('voter_login.html')


@app.route('/voter/aadhaar', methods=['GET', 'POST'])
def voter_aadhaar():
    email = session.get('voter_email')
    app.logger.debug('[AADHAAR] %s /voter/aadhaar  session=%s', request.method, dict(session))
    if not email:
        app.logger.warning('[AADHAAR] No voter_email in session — redirecting to login')
        flash('Session expired. Please log in again.', 'error')
        return redirect(url_for('voter_login'))

    if request.method == 'POST':
        voter = Voter.query.filter_by(email=email).first()
        if not voter:
            flash('Voter record not found. Please try again.', 'error')
            return redirect(url_for('voter_login'))

        if voter.has_voted:
            flash('You have already cast your vote.', 'error')
            session.pop('voter_email', None)
            return redirect(url_for('index'))

        app.logger.debug('[AADHAAR] POST gate check — voter=%s aadhaar_number=%s file=%s',
                         email, voter.aadhaar_number, voter.aadhaar_file_path)

        # Gate: eAadhaar download must have been confirmed (either file captured or flag set)
        download_confirmed = voter.aadhaar_file_path and (
            voter.aadhaar_file_path == '__downloaded__'
            or os.path.exists(voter.aadhaar_file_path)
        )
        if not download_confirmed:
            app.logger.warning('[AADHAAR] Gate blocked — download not confirmed for %s', email)
            flash('eAadhaar download not detected. Please complete the download first.', 'error')
            return redirect(url_for('voter_aadhaar'))

        session['voter_verified'] = True
        session['voter_id'] = voter.id
        return redirect(url_for('voter_vote'))

    # Fresh proxy session every time voter lands here
    old_sid = session.pop('_proxy_sid', None)
    if old_sid:
        _proxy_sessions.pop(old_sid, None)

    return render_template('voter_aadhaar.html')


@app.route('/voter/vote', methods=['GET', 'POST'])
@voter_verified_required
def voter_vote():
    voter_id = session.get('voter_id')
    voter = Voter.query.get(voter_id)

    if voter is None:
        flash('Voter record not found. Please log in again.', 'error')
        return redirect(url_for('voter_login'))

    if voter.has_voted:
        flash('You have already cast your vote.', 'error')
        return redirect(url_for('voter_success'))

    candidates = Candidate.query.all()

    if request.method == 'POST':
        candidate_id = request.form.get('candidate_id')
        if not candidate_id:
            flash('Please select a candidate before submitting.', 'error')
            return render_template('voter_vote.html', candidates=candidates)

        candidate = Candidate.query.get(int(candidate_id))
        if not candidate:
            flash('Invalid candidate selected.', 'error')
            return render_template('voter_vote.html', candidates=candidates)

        # Record the vote
        vote = Vote(voter_id=voter.id, candidate_id=candidate.id, voted_at=datetime.utcnow())
        voter.has_voted = True
        voter.voted_at = datetime.utcnow()
        db.session.add(vote)
        db.session.commit()

        session['voted_candidate'] = candidate.name
        session.pop('voter_verified', None)
        session.pop('voter_id', None)
        session.pop('voter_aadhaar', None)

        return redirect(url_for('voter_success'))

    return render_template('voter_vote.html', candidates=candidates)


@app.route('/voter/success')
def voter_success():
    candidate_name = session.pop('voted_candidate', None)
    return render_template('voter_success.html', candidate_name=candidate_name)


@app.route('/voter/logout', methods=['POST'])
def voter_logout():
    session.pop('voter_email', None)
    session.pop('voter_verified', None)
    session.pop('voter_id', None)
    session.pop('voted_candidate', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))


# ---------------------------------------------------------------------------
# Database initialisation & seeding
# ---------------------------------------------------------------------------

def init_db():
    db.create_all()

    # Seed admin
    if Admin.query.count() == 0:
        admin = Admin(username='admin')
        admin.set_password('admin123')
        db.session.add(admin)

    # Seed candidates
    if Candidate.query.count() == 0:
        candidates = [
            Candidate(
                name='MK Stalin',
                party='DMK – Dravida Munnetra Kazhagam',
                description=(
                    'Current Chief Minister of Tamil Nadu since 2021. '
                    'President of DMK and son of legendary leader M. Karunanidhi. '
                    'Known for welfare schemes, industrial investments, and social justice policies.'
                ),
                image_url='/static/images/stalin.jpg',
            ),
            Candidate(
                name='Edappadi K. Palaniswami',
                party='AIADMK – All India Anna Dravida Munnetra Kazhagam',
                description=(
                    'Former Chief Minister of Tamil Nadu (2017–2021) and AIADMK General Secretary. '
                    'Known for infrastructure development, TASMAC reforms, and managing '
                    'the state during the Cyclone Gaja recovery and early COVID-19 period.'
                ),
                image_url='/static/images/eps.jpg',
            ),
            Candidate(
                name='Thalapathy Vijay',
                party='TVK – Tamilaga Vettri Kazhagam',
                description=(
                    'Film actor turned politician and founder of Tamilaga Vettri Kazhagam. '
                    'Entered active politics in 2024 with a focus on youth empowerment, '
                    'social equality, and anti-corruption governance.'
                ),
                image_url='/static/images/vijay.jpg',
            ),
            Candidate(
                name='Seeman',
                party='NTK – Nam Tamilar Katchi',
                description=(
                    'Leader of Nam Tamilar Katchi and a prominent voice for Tamil nationalism. '
                    'Advocates for Tamil Eelam, farmers\' rights, and opposes Hindi imposition. '
                    'Known for grassroots mobilisation across Tamil Nadu.'
                ),
                image_url='/static/images/seeman.jpg',
            ),
            Candidate(
                name='K. Annamalai',
                party='BJP – Bharatiya Janata Party (Tamil Nadu)',
                description=(
                    'Tamil Nadu BJP President and former IPS officer. '
                    'Known for his aggressive campaigning style, anti-corruption stance, '
                    'and efforts to expand the BJP\'s footprint in Tamil Nadu.'
                ),
                image_url='/static/images/annamalai.jpg',
            ),
        ]
        db.session.add_all(candidates)

    db.session.commit()


# Initialise DB and seed data inside app context
with app.app_context():
    init_db()


if __name__ == '__main__':
    app.run(debug=True)
