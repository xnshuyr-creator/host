import os, sys, subprocess, threading, time, secrets, uuid, shutil, json
from pathlib import Path

for mod in ('flask', 'psutil', 'cryptography'):
    try:
        __import__(mod)
    except ImportError:
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', mod])

import psutil
import socket, urllib.request, ipaddress
from flask import Flask, request, session, jsonify, send_from_directory, abort, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).resolve().parent / 'hosted_projects'
ROOT.mkdir(exist_ok=True)
STATE = ROOT.parent / '.xns_password'
PROJ_PASS_FILE = ROOT.parent / '.xns_proj_passwords.json'
LOGDIR = ROOT.parent / '.xns_logs'
LOGDIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.config.update(
    MAX_CONTENT_LENGTH=256 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict'
)

TASKS = {}
LOCK = threading.RLock()

XNS_LOGO_SVG = '''<svg width="38" height="38" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="xnsGrad" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#34f5c5"/>
      <stop offset="55%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#a855f7"/>
    </linearGradient>
  </defs>
  <polygon points="32,3 57,17.5 57,46.5 32,61 7,46.5 7,17.5" fill="rgba(52,245,197,0.09)" stroke="url(#xnsGrad)" stroke-width="2.6"/>
  <polygon points="32,11 49,21 49,43 32,53 15,43 15,21" fill="none" stroke="rgba(255,255,255,0.14)" stroke-width="1"/>
  <path d="M22 22L42 42M42 22L22 42" stroke="url(#xnsGrad)" stroke-width="4.4" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="3.5" fill="#ffffff"/>
</svg>'''

def load_proj_passwords():
    if PROJ_PASS_FILE.exists():
        try:
            return json.loads(PROJ_PASS_FILE.read_text(encoding='utf8'))
        except Exception:
            return {}
    return {}

def save_proj_passwords(data_dict):
    PROJ_PASS_FILE.write_text(json.dumps(data_dict, indent=2), encoding='utf8')
    try:
        os.chmod(PROJ_PASS_FILE, 0o600)
    except Exception:
        pass

def project_exists(p):
    if not p or p in ('.', '..') or not all(c.isalnum() or c in '-_' for c in p):
        return False
    base = (ROOT / p).resolve()
    return base.is_relative_to(ROOT.resolve()) and base.is_dir() and (p in load_proj_passwords())

def path(project, name=''):
    if not project or project in ('.', '..') or not all(c.isalnum() or c in '-_' for c in project):
        abort(400, 'Invalid project name')
    p = ROOT / project
    q = (p / name).resolve()
    if not q.is_relative_to(p.resolve()) or not p.resolve().is_relative_to(ROOT.resolve()):
        abort(400, 'Invalid path')
    return q

def data():
    return request.get_json(silent=True) or {}

def check_project_access(p):
    if not project_exists(p):
        unlocked = session.get('unlocked_projects', [])
        if p in unlocked:
            unlocked.remove(p)
            session['unlocked_projects'] = unlocked
        abort(404, 'Project does not exist or has been deleted by Admin')
    if p in session.get('unlocked_projects', []):
        if request.method not in ('GET', 'HEAD') and request.headers.get('X-CSRF') != session.get('csrf'):
            abort(403, 'Invalid session token, refresh page')
        return True
    abort(401, 'Project password required')

@app.before_request
def guard():
    public_endpoints = ('index', 'login', 'shared_project_page', 'shared_project_auth', 'ping')
    if request.endpoint in public_endpoints:
        return
    if request.endpoint and request.endpoint.startswith('proj_'):
        p = request.view_args.get('p')
        check_project_access(p)
        return
    if not session.get('auth'):
        abort(401, 'Admin login required')
    if request.method not in ('GET', 'HEAD') and request.headers.get('X-CSRF') != session.get('csrf'):
        abort(403, 'Invalid request token')

@app.errorhandler(Exception)
def error(e):
    return jsonify(error=str(e)), getattr(e, 'code', 500) or 500

@app.get('/ping')
def ping():
    return jsonify(status='alive', ts=int(time.time())), 200

# ================= PROCESS & INTERACTIVE STDIN ENGINE =================
def launch(p, n, cmd=None):
    base = path(p)
    if not base.is_dir():
        abort(404, 'Project missing')
    is_file_run = (cmd is None)
    if cmd is None:
        f = path(p, n)
        if not f.is_file():
            abort(404, 'File missing')
        runtime = {'.py': [sys.executable, '-u'], '.js': ['node'], '.sh': ['bash']}.get(f.suffix.lower())
        if not runtime:
            abort(400, 'Unsupported runtime')
        cmd = runtime + [str(f)]
    tid = uuid.uuid4().hex
    log = LOGDIR / (tid + '.log')
    out = log.open('ab', buffering=0)
    proc = subprocess.Popen(
        cmd,
        cwd=base,
        stdout=out,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE,
        bufsize=0,
        env={**os.environ, 'PYTHONUNBUFFERED': '1', 'FORCE_COLOR': '0'}
    )
    with LOCK:
        TASKS[tid] = dict(
            proc=proc, out=out, project=p, file=n, cmd=cmd,
            log=log, start=time.time(), is_file=is_file_run
        )
    return tid

def send_stdin(t, text):
    proc = t['proc']
    if proc.poll() is not None:
        abort(400, 'Process has already exited')
    if not proc.stdin:
        abort(400, 'Process stdin is closed')
    try:
        payload = (text + '\n').encode('utf8')
        proc.stdin.write(payload)
        proc.stdin.flush()
        t['out'].write(f'> {text}\n'.encode('utf8'))
    except Exception as ex:
        abort(400, f'Failed to send input: {ex}')

def stop(t):
    proc = t['proc']
    if proc.poll() is None:
        try:
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
            for x in children:
                x.terminate()
            parent.terminate()
            _, alive = psutil.wait_procs(children + [parent], timeout=2)
            for x in alive:
                x.kill()
        except psutil.NoSuchProcess:
            pass
    try:
        if t.get('out') and not t['out'].closed:
            t['out'].close()
    except Exception:
        pass

# ================= ADMIN ROUTES =================
@app.post('/login')
def login():
    if not STATE.exists() or not check_password_hash(STATE.read_text(), str(data().get('password', ''))):
        return jsonify(error='Wrong admin password'), 401
    unlocked = session.get('unlocked_projects', [])
    session.clear()
    session['auth'] = True
    session['unlocked_projects'] = unlocked
    session['csrf'] = secrets.token_hex(24)
    return jsonify(csrf=session['csrf'])

@app.get('/api/projects')
def projects():
    return jsonify(sorted(p.name for p in ROOT.iterdir() if p.is_dir() and not p.is_symlink()))

@app.post('/api/projects')
def create():
    d = data()
    name = str(d.get('name', '')).strip()
    pwd = str(d.get('password', '')).strip()
    if not pwd:
        abort(400, 'Project password is required')
    p = path(name)
    if p.exists():
        abort(400, 'Project already exists')
    p.mkdir(exist_ok=True)
    passwords = load_proj_passwords()
    passwords[name] = generate_password_hash(pwd)
    save_proj_passwords(passwords)
    return jsonify(ok=True)

@app.delete('/api/projects/<p>')
def delete_project(p):
    with LOCK:
        for tid, t in list(TASKS.items()):
            if t['project'] == p:
                stop(t)
                try:
                    t['log'].unlink(missing_ok=True)
                except Exception:
                    pass
                del TASKS[tid]
    target = path(p)
    if target.exists():
        shutil.rmtree(target)
    passwords = load_proj_passwords()
    if p in passwords:
        del passwords[p]
        save_proj_passwords(passwords)
    return jsonify(ok=True)

@app.route('/api/files/<p>', methods=['GET', 'POST'])
def files(p):
    base = path(p)
    base.mkdir(exist_ok=True)
    if request.method == 'POST':
        for f in request.files.getlist('files'):
            if not f.filename:
                continue
            dest = path(p, Path(f.filename.replace('\\', '/')).name)
            f.save(dest)
    return jsonify([
        {'name': str(f.relative_to(base)), 'size': f.stat().st_size}
        for f in sorted(base.rglob('*'))
        if f.is_file() and not f.is_symlink() and not any(x.startswith('.') for x in f.relative_to(base).parts)
    ])

@app.route('/api/file/<p>/<path:n>', methods=['GET', 'POST', 'DELETE'])
def file(p, n):
    f = path(p, n)
    if request.method == 'POST':
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(data()['content'], encoding='utf8')
    elif request.method == 'DELETE':
        f.unlink()
    else:
        return jsonify(content=f.read_text(encoding='utf8'))
    return jsonify(ok=True)

@app.get('/download/<p>/<path:n>')
def download(p, n):
    return send_from_directory(path(p), str(path(p, n).relative_to(path(p))), as_attachment=True)

@app.get('/hosted/<p>/<path:n>')
def hosted(p, n):
    r = send_from_directory(path(p), str(path(p, n).relative_to(path(p))))
    r.headers['Content-Security-Policy'] = "sandbox allow-scripts allow-forms allow-same-origin; default-src * 'unsafe-inline' 'unsafe-eval' data: blob:;"
    return r

@app.post('/api/run')
def run():
    d = data()
    return jsonify(id=launch(d['project'], d['file']))

@app.post('/api/terminal')
def terminal():
    d = data()
    cmd = str(d.get('cmd', '')).strip()
    if not cmd:
        abort(400, 'Empty command')
    args = ['cmd.exe', '/d', '/c', cmd] if os.name == 'nt' else ['/bin/sh', '-c', cmd]
    return jsonify(id=launch(d['project'], 'Terminal: ' + cmd, args))

@app.post('/api/task/<tid>/input')
def task_input(tid):
    if tid not in TASKS:
        abort(404, 'Task not found')
    txt = str(data().get('input', ''))
    send_stdin(TASKS[tid], txt)
    return jsonify(ok=True)

@app.post('/api/task/<tid>/<action>')
def task(tid, action):
    if tid not in TASKS:
        abort(404, 'Task not found')
    t = TASKS[tid]
    stop(t)
    if action == 'restart':
        return jsonify(id=launch(t['project'], t['file'], None if t.get('is_file') else t['cmd']))
    return jsonify(ok=True)

@app.get('/api/log/<tid>')
def logs(tid):
    if tid not in TASKS:
        abort(404, 'Log not found')
    t = TASKS[tid]
    with t['log'].open('rb') as f:
        f.seek(max(0, f.seek(0, 2) - 65536))
        return jsonify(
            log=f.read().decode('utf8', 'replace'),
            running=(t['proc'].poll() is None)
        )

@app.get('/api/status')
def status():
    rows = []
    now = time.time()
    for tid, t in list(TASKS.items()):
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        rows.append(dict(
            id=tid, project=t['project'], file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start']), is_file=bool(t.get('is_file'))
        ))
    return jsonify(
        cpu=psutil.cpu_percent(),
        ram=psutil.virtual_memory().percent,
        disk=psutil.disk_usage(str(ROOT)).percent,
        tasks=rows
    )

@app.get('/api/all_stats')
def all_stats():
    now = time.time()
    all_tasks = []
    for tid, t in list(TASKS.items()):
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        all_tasks.append(dict(
            id=tid, project=t['project'], file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start']),
            started_at=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t['start'])),
            is_file=bool(t.get('is_file'))
        ))

    proj_list = []
    for p_dir in sorted(ROOT.iterdir()):
        if not p_dir.is_dir() or p_dir.is_symlink():
            continue
        pname = p_dir.name
        p_files = [
            {'name': str(f.relative_to(p_dir)), 'size': f.stat().st_size}
            for f in sorted(p_dir.rglob('*'))
            if f.is_file() and not f.is_symlink() and not any(x.startswith('.') for x in f.relative_to(p_dir).parts)
        ]
        p_tasks = [tk for tk in all_tasks if tk['project'] == pname]
        running_tasks = [tk for tk in p_tasks if tk['running']]
        total_ram = round(sum(tk['ram'] for tk in running_tasks), 1)
        proj_list.append(dict(
            name=pname,
            file_count=len(p_files),
            files=p_files,
            tasks=p_tasks,
            running_count=len(running_tasks),
            total_ram=total_ram
        ))

    return jsonify(
        cpu=psutil.cpu_percent(),
        ram=psutil.virtual_memory().percent,
        disk=psutil.disk_usage(str(ROOT)).percent,
        total_projects=len(proj_list),
        active_users=sum(1 for x in proj_list if x['running_count'] > 0),
        total_running=sum(x['running_count'] for x in proj_list),
        projects=proj_list
    )

# ================= ASSIGNED PROJECT CLIENT ROUTES (/p/<p>) =================
@app.get('/p/<p>')
def shared_project_page(p):
    if not project_exists(p):
        return render_template_string(REVOKED_HTML, logo=XNS_LOGO_SVG), 404
    if p in session.get('unlocked_projects', []):
        if not session.get('csrf'):
            session['csrf'] = secrets.token_hex(24)
        return render_template_string(CLIENT_PANEL_HTML, project=p, csrf=session['csrf'], logo=XNS_LOGO_SVG)
    return render_template_string(SHARED_LOGIN_HTML, project=p, logo=XNS_LOGO_SVG)

@app.post('/p/<p>/unlock')
def shared_project_auth(p):
    if not project_exists(p):
        return jsonify(error='Project not found or deleted'), 404
    pwd = str(data().get('password', ''))
    passwords = load_proj_passwords()
    hashed = passwords.get(p)
    if not hashed or not check_password_hash(hashed, pwd):
        return jsonify(error='Wrong project password'), 401
    unlocked = session.get('unlocked_projects', [])
    if p not in unlocked:
        unlocked.append(p)
    session['unlocked_projects'] = unlocked
    if not session.get('csrf'):
        session['csrf'] = secrets.token_hex(24)
    return jsonify(ok=True, csrf=session['csrf'])

@app.post('/p/<p>/logout')
def proj_logout(p):
    unlocked = session.get('unlocked_projects', [])
    if p in unlocked:
        unlocked.remove(p)
        session['unlocked_projects'] = unlocked
    return jsonify(ok=True)

@app.route('/p/<p>/api/files', methods=['GET', 'POST'])
def proj_files(p):
    base = path(p)
    if request.method == 'POST':
        for f in request.files.getlist('files'):
            if not f.filename:
                continue
            dest = path(p, Path(f.filename.replace('\\', '/')).name)
            f.save(dest)
    return jsonify([
        {'name': str(f.relative_to(base)), 'size': f.stat().st_size}
        for f in sorted(base.rglob('*'))
        if f.is_file() and not f.is_symlink() and not any(x.startswith('.') for x in f.relative_to(base).parts)
    ])

@app.route('/p/<p>/api/file/<path:n>', methods=['GET', 'POST', 'DELETE'])
def proj_file(p, n):
    f = path(p, n)
    if request.method == 'POST':
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(data()['content'], encoding='utf8')
    elif request.method == 'DELETE':
        f.unlink()
    else:
        return jsonify(content=f.read_text(encoding='utf8'))
    return jsonify(ok=True)

@app.get('/p/<p>/download/<path:n>')
def proj_download(p, n):
    return send_from_directory(path(p), str(path(p, n).relative_to(path(p))), as_attachment=True)

@app.get('/p/<p>/hosted/<path:n>')
def proj_hosted(p, n):
    r = send_from_directory(path(p), str(path(p, n).relative_to(path(p))))
    r.headers['Content-Security-Policy'] = "sandbox allow-scripts allow-forms allow-same-origin; default-src * 'unsafe-inline' 'unsafe-eval' data: blob:;"
    return r

@app.post('/p/<p>/api/run')
def proj_run(p):
    d = data()
    return jsonify(id=launch(p, d['file']))

@app.post('/p/<p>/api/terminal')
def proj_terminal(p):
    d = data()
    cmd = str(d.get('cmd', '')).strip()
    if not cmd:
        abort(400, 'Empty command')
    args = ['cmd.exe', '/d', '/c', cmd] if os.name == 'nt' else ['/bin/sh', '-c', cmd]
    return jsonify(id=launch(p, 'Terminal: ' + cmd, args))

@app.post('/p/<p>/api/task/<tid>/input')
def proj_task_input(p, tid):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Task not found')
    txt = str(data().get('input', ''))
    send_stdin(TASKS[tid], txt)
    return jsonify(ok=True)

@app.post('/p/<p>/api/task/<tid>/<action>')
def proj_task(p, tid, action):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Task not found')
    t = TASKS[tid]
    stop(t)
    if action == 'restart':
        return jsonify(id=launch(t['project'], t['file'], None if t.get('is_file') else t['cmd']))
    return jsonify(ok=True)

@app.get('/p/<p>/api/log/<tid>')
def proj_logs(p, tid):
    if tid not in TASKS or TASKS[tid]['project'] != p:
        abort(404, 'Log not found')
    t = TASKS[tid]
    with t['log'].open('rb') as f:
        f.seek(max(0, f.seek(0, 2) - 65536))
        return jsonify(
            log=f.read().decode('utf8', 'replace'),
            running=(t['proc'].poll() is None)
        )

@app.get('/p/<p>/api/status')
def proj_status(p):
    rows = []
    now = time.time()
    for tid, t in list(TASKS.items()):
        if t['project'] != p:
            continue
        proc = t['proc']
        code = proc.poll()
        mem = 0
        if code is None:
            try:
                mem = round(psutil.Process(proc.pid).memory_info().rss / 1048576, 1)
            except psutil.Error:
                pass
        rows.append(dict(
            id=tid, file=t['file'], pid=proc.pid,
            running=(code is None),
            status='Running' if code is None else 'Exited ' + str(code),
            ram=mem, uptime=int(now - t['start'])
        ))
    return jsonify(tasks=rows)

@app.get('/')
def index():
    return render_template_string(HTML, csrf=session.get('csrf', ''), logo=XNS_LOGO_SVG)

# ================= NEXT-GEN ULTRA-GLASS UI (ZERO-LAG) =================
BASE_CSS = r'''
  :root{
    --bg:#04070e;
    --glass:linear-gradient(155deg, rgba(18,30,49,0.92), rgba(9,15,27,0.96));
    --glass-sub:rgba(6,11,20,0.82);
    --border:rgba(52,245,197,0.22);
    --border-bright:rgba(52,245,197,0.5);
    --accent:#34f5c5;
    --accent2:#38bdf8;
    --purple:#a855f7;
    --danger:#ff6b81;
    --warn:#fbbf24;
    --text:#eef8ff;
    --muted:#87a6bf;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html{scroll-behavior:smooth}
  body{
    margin:0;min-height:100vh;color:var(--text);
    font:14px/1.5 'Inter','Segoe UI',system-ui,-apple-system,sans-serif;
    background:
      radial-gradient(circle at 12% 8%, rgba(56,189,248,0.16) 0%, transparent 42%),
      radial-gradient(circle at 88% 88%, rgba(52,245,197,0.14) 0%, transparent 45%),
      radial-gradient(circle at 50% 45%, rgba(168,85,247,0.08) 0%, transparent 55%),
      #04070e;
    overflow-x:hidden;
  }

  .glass-card{
    background:var(--glass);
    border:1px solid var(--border);
    border-radius:20px;
    box-shadow:0 14px 34px rgba(0,0,0,0.5), inset 0 1px 0 rgba(255,255,255,0.09);
    transform:translateZ(0);
  }

  header{
    margin:12px;padding:16px 22px;
    display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;
  }
  .brand{display:flex;align-items:center;gap:13px}
  .brand h1{
    margin:0;font-size:22px;letter-spacing:1.6px;font-weight:800;
    background:linear-gradient(90deg,#34f5c5,#38bdf8,#c084fc);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .brand .sub{font-size:12px;color:var(--muted);letter-spacing:0.3px}

  .meters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .meter{
    background:rgba(5,10,18,0.85);border:1px solid rgba(52,245,197,0.22);
    border-radius:12px;padding:6px 11px;min-width:86px;
  }
  .meter-top{display:flex;justify-content:space-between;font-size:11px;font-weight:700;color:#b8f9e6;margin-bottom:4px}
  .meter-bar{height:4px;border-radius:99px;background:rgba(255,255,255,0.08);overflow:hidden}
  .meter-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#34f5c5,#38bdf8);transition:width .35s ease}

  .pill{
    padding:6px 13px;border-radius:999px;font-size:12px;font-weight:700;
    background:rgba(52,245,197,0.11);border:1px solid rgba(52,245,197,0.3);color:#9bfbe2;
  }
  .badge-live{
    display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:700;background:rgba(52,245,197,0.14);color:#34f5c5;border:1px solid rgba(52,245,197,0.35);
  }
  .badge-idle{
    display:inline-block;padding:3px 9px;border-radius:99px;
    font-size:11px;font-weight:600;background:rgba(255,255,255,0.06);color:var(--muted);
  }

  section{padding:18px;margin:12px}
  h2{
    margin:0 0 12px;font-size:12px;text-transform:uppercase;letter-spacing:1.3px;
    color:var(--accent);display:flex;align-items:center;gap:8px;font-weight:700;
  }
  h2::before{content:'';width:6px;height:6px;border-radius:50%;background:var(--accent);box-shadow:0 0 8px var(--accent)}

  input,textarea{
    font:inherit;background:var(--glass-sub);color:#f0f9ff;
    border:1px solid rgba(120,175,215,0.25);border-radius:12px;
    padding:10px 13px;margin:3px 0;outline:none;transition:border-color .15s ease;
  }
  input:focus,textarea:focus{border-color:var(--accent)}
  button{
    font:inherit;font-weight:600;font-size:12.5px;cursor:pointer;
    background:rgba(52,245,197,0.11);color:#85f7d7;
    border:1px solid rgba(52,245,197,0.3);border-radius:11px;
    padding:8px 13px;margin:2px;transition:background .15s ease, transform .1s ease;
  }
  button:hover{background:rgba(52,245,197,0.22);border-color:var(--accent)}
  button:active{transform:scale(0.97)}
  button.primary{
    background:linear-gradient(135deg,#34f5c5,#29b6f6);color:#031219;border:none;font-weight:700;
  }
  button.danger{
    background:rgba(255,107,129,0.12);color:#ff94a4;border-color:rgba(255,107,129,0.32);
  }
  button.danger:hover{background:rgba(255,107,129,0.24);border-color:#ff6b81}
  button.share{
    background:rgba(56,189,248,0.13);color:#7dd3fc;border-color:rgba(56,189,248,0.34);
  }
  button.share:hover{background:rgba(56,189,248,0.25);border-color:#38bdf8}
  button.purple{
    background:rgba(168,85,247,0.16);color:#d8b4fe;border-color:rgba(168,85,247,0.4);
  }
  button.purple:hover{background:rgba(168,85,247,0.28);border-color:#a855f7}

  .term-wrap{
    background:#03060c;border:1px solid rgba(52,245,197,0.28);
    border-radius:14px;overflow:hidden;box-shadow:inset 0 2px 12px rgba(0,0,0,0.65);
  }
  .term-head{
    background:rgba(15,25,42,0.9);padding:8px 13px;
    border-bottom:1px solid rgba(255,255,255,0.07);
    display:flex;align-items:center;justify-content:space-between;gap:8px;
    font-size:11.5px;color:var(--muted);
  }
  .dots{display:flex;gap:5px}
  .dots i{width:9px;height:9px;border-radius:50%;display:inline-block}
  .term-wrap pre{
    margin:0;border:none;border-radius:0;background:transparent;
    height:245px;padding:13px;color:#d6eeff;
  }
  .stdin-bar{
    display:flex;align-items:center;gap:6px;padding:8px 10px;
    background:rgba(10,18,30,0.95);border-top:1px solid rgba(52,245,197,0.22);
  }
  .stdin-prompt{color:var(--accent);font-family:monospace;font-weight:800;font-size:14px;padding-left:4px}
  .stdin-bar input{
    flex:1;margin:0;border:none;background:transparent;padding:7px 8px;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:13px;color:#fff;
  }
  .stdin-bar input:focus{box-shadow:none}

  textarea,pre{
    width:100%;background:#03070d;border:1px solid rgba(120,175,215,0.2);
    border-radius:12px;padding:13px;white-space:pre-wrap;overflow:auto;
    font-family:'JetBrains Mono','Fira Code',monospace;font-size:12.5px;color:#cde6f7;
  }
  textarea{min-height:230px;margin-top:8px}
  [hidden]{display:none!important}

  .line{
    display:flex;align-items:center;flex-wrap:wrap;gap:6px;
    background:rgba(6,11,20,0.78);border:1px solid rgba(255,255,255,0.07);
    border-radius:13px;padding:9px 12px;margin-top:8px;
  }
  .line.active{border-color:var(--accent);background:rgba(13,28,42,0.88)}
  .line span{flex:1;overflow-wrap:anywhere;font-weight:500}
  .row-inputs{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .row-inputs input{flex:1;min-width:130px}

  #toast{
    position:fixed;bottom:18px;right:18px;z-index:9999;
    padding:11px 16px;border-radius:12px;font-size:13px;font-weight:600;
    background:#0c1624;border:1px solid var(--accent);color:#fff;
    box-shadow:0 10px 25px rgba(0,0,0,0.6);
    transform:translateY(80px);opacity:0;transition:transform .22s ease, opacity .22s ease;pointer-events:none;
  }
  #toast.show{transform:translateY(0);opacity:1}
'''

REVOKED_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Project Unavailable // XNS HOST</title>
<style>''' + BASE_CSS + r'''
  body{display:flex;align-items:center;justify-content:center;padding:20px}
  .box{max-width:410px;width:100%;padding:32px 24px;text-align:center}
</style></head><body>
<div class="glass-card box">
  <div style="margin-bottom:12px">{{ logo|safe }}</div>
  <h1 style="margin:0 0 8px;font-size:20px;color:#ff8fa0">Access Revoked / 404</h1>
  <p style="color:var(--muted);font-size:13.5px;margin:0">This project has been deleted or disabled by the administrator.</p>
</div></body></html>'''

SHARED_LOGIN_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ project }} // XNS HOST</title>
<style>''' + BASE_CSS + r'''
  body{display:flex;align-items:center;justify-content:center;padding:20px}
  .box{max-width:400px;width:100%;padding:32px 26px;text-align:center}
  .badge{display:inline-block;padding:4px 12px;border-radius:99px;font-size:11px;font-weight:700;letter-spacing:1.2px;color:var(--accent);background:rgba(52,245,197,0.12);border:1px solid rgba(52,245,197,0.3);margin:10px 0}
  input,button{width:100%;margin-top:10px}
</style></head><body>
<div class="glass-card box">
  <div>{{ logo|safe }}</div>
  <div class="badge">XNS HOST // PROTECTED</div>
  <h1 style="margin:6px 0;font-size:22px">{{ project }}</h1>
  <p style="color:var(--muted);font-size:13px;margin:0 0 14px">Enter project password to unlock workspace</p>
  <input id="pw" type="password" placeholder="Project password..." autofocus>
  <button class="primary" style="padding:12px" onclick="unlock()">Unlock Workspace</button>
  <div id="err" style="color:#ff8fa0;font-size:13px;margin-top:12px;min-height:18px"></div>
</div>
<script>
  document.getElementById('pw').addEventListener('keydown',e=>{if(e.key==='Enter')unlock()});
  async function unlock(){
    const pw=document.getElementById('pw').value,err=document.getElementById('err');
    err.textContent='';
    try{
      const r=await fetch('/p/{{ project }}/unlock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
      const d=await r.json();
      if(!r.ok)throw Error(d.error||'Access denied');
      location.reload();
    }catch(e){err.textContent=e.message}
  }
</script></body></html>'''

CLIENT_PANEL_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ project }} // XNS HOST</title>
<style>''' + BASE_CSS + r'''
  .grid{max-width:1050px;margin:0 auto}
</style></head><body>
<div id="toast"></div>

<div class="grid">
  <header class="glass-card">
    <div class="brand">
      {{ logo|safe }}
      <div>
        <h1>{{ project }}</h1>
        <div class="sub">XNS HOST · Isolated Workspace</div>
      </div>
    </div>
    <div style="display:flex;align-items:center;gap:8px">
      <span class="pill" id="taskCount">0 Running</span>
      <button class="danger" onclick="lockWorkspace()">Lock</button>
    </div>
  </header>

  <section class="glass-card">
    <h2>Project Files (Upload / Replace / Edit / Run)</h2>
    <div class="row-inputs">
      <input type="file" id="upload" multiple>
      <button id="up" class="primary">Upload / Replace</button>
      <button id="new">+ Create File</button>
    </div>
    <div id="files" style="margin-top:10px"></div>

    <div id="edit" hidden style="margin-top:14px">
      <input id="fn" placeholder="Filename (e.g. bot.py, index.js, index.html)" style="width:100%">
      <textarea id="content" placeholder="Write or edit code here..."></textarea>
      <button id="save" class="primary">Save File</button>
      <button onclick="$('edit').hidden=true">Close Editor</button>
    </div>
  </section>

  <section class="glass-card">
    <h2>Package Installer & Shell (pip / npm)</h2>
    <div class="row-inputs">
      <input id="cmd" placeholder="pip install requests  OR  npm install express">
      <button id="exec" class="primary">Run Command</button>
    </div>
  </section>

  <section class="glass-card">
    <h2>Running Processes (Multi-File Support)</h2>
    <div id="tasks"></div>

    <h2 style="margin-top:18px">Interactive Live Terminal (Send Input & Logs)</h2>
    <div class="term-wrap">
      <div class="term-head">
        <div class="dots"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
        <span id="termTarget">No process selected</span>
      </div>
      <pre id="log">Click "▶ Run" on any .py / .js / .sh file or select "Console" on a task...</pre>
      <div class="stdin-bar">
        <span class="stdin-prompt">&gt;_</span>
        <input id="stdinInput" placeholder="Type input for running script (e.g. OTP, choice, y/n) & press Enter...">
        <button id="sendStdin" class="primary">Send</button>
      </div>
    </div>
  </section>
</div>

<script>
const $=id=>document.getElementById(id);
const PROJ={{ project|tojson }};
const BASE='/p/'+encodeURIComponent(PROJ);
let csrf={{ csrf|tojson }},selected='',lastTasksJson='',lastLogText='';
const enc=encodeURIComponent;

function fmtUp(s){
  let h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=s%60;
  return (h?h+'h ':'')+(m||h?m+'m ':'')+sec+'s';
}

function toast(t){
  const el=$('toast');el.textContent=t;el.classList.add('show');
  clearTimeout(el._t);el._t=setTimeout(()=>el.classList.remove('show'),2600);
}

async function api(url,method='GET',body){
  let headers={'X-CSRF':csrf};
  if(body&&!(body instanceof FormData)){
    headers['Content-Type']='application/json';
    body=JSON.stringify(body);
  }
  let r=await fetch(BASE+url,{method,headers,body});
  if(r.status===401||r.status===404){
    location.reload();
    return;
  }
  let d=await r.json();
  if(!r.ok)throw Error(d.error||r.status);
  return d;
}

function act(fn){return async()=>{try{await fn()}catch(e){toast(e.message)}}}
function button(label,fn,cls=''){
  let b=document.createElement('button');b.textContent=label;if(cls)b.className=cls;b.onclick=act(fn);return b;
}
function row(box,label,isActive=false){
  let d=document.createElement('div');d.className='line'+(isActive?' active':'');
  let s=document.createElement('span');s.textContent=label;d.append(s);box.append(d);return d;
}

async function lockWorkspace(){
  await api('/logout','POST');
  location.reload();
}

async function loadFiles(){
  let list=await api('/api/files');
  if(!list)return;
  $('files').replaceChildren();
  if(!list.length){
    $('files').innerHTML='<div style="color:var(--muted);font-size:13px;padding:8px">No files yet. Upload or create a file above.</div>';
    return;
  }
  for(let f of list){
    let n=f.name.split('/').map(enc).join('/');
    let d=row($('files'),`${f.name} · ${f.size} B`);
    d.append(
      button('View / Edit',async()=>{
        let a=await api('/api/file/'+n);
        $('fn').value=f.name;$('content').value=a.content;$('edit').hidden=false;
      }),
      button('Download',()=>window.open(BASE+'/download/'+n)),
      button('Delete',async()=>{
        if(confirm('Delete '+f.name+'?')){await api('/api/file/'+n,'DELETE');await loadFiles();toast('File deleted')}
      },'danger')
    );
    if(/\.(py|js|sh)$/i.test(f.name)){
      d.append(button('▶ Run',async()=>{
        selected=(await api('/api/run','POST',{file:f.name})).id;
        lastTasksJson='';lastLogText='';await refresh();toast('Started '+f.name);
        $('stdinInput').focus();
      },'primary'));
    }
    if(/\.html?$/i.test(f.name)){
      d.append(button('Preview ↗',()=>window.open(BASE+'/hosted/'+n),'share'));
    }
  }
}

$('up').onclick=act(async()=>{
  let fd=new FormData();
  for(let f of $('upload').files)fd.append('files',f);
  if(!$('upload').files.length)throw Error('Select files first');
  await api('/api/files','POST',fd);
  $('upload').value='';await loadFiles();toast('Files uploaded / replaced');
});

$('new').onclick=()=>{
  $('fn').value='';$('content').value='';$('edit').hidden=false;
};

$('save').onclick=act(async()=>{
  let n=$('fn').value.trim();
  if(!n)throw Error('Enter filename');
  await api('/api/file/'+n.split('/').map(enc).join('/'),'POST',{content:$('content').value});
  await loadFiles();toast('Saved '+n);
});

$('exec').onclick=act(async()=>{
  let cmd=$('cmd').value.trim();
  if(!cmd)return;
  selected=(await api('/api/terminal','POST',{cmd})).id;
  $('cmd').value='';lastTasksJson='';lastLogText='';await refresh();toast('Running command...');
});

$('stdinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('sendStdin').click()});
$('sendStdin').onclick=act(async()=>{
  if(!selected)throw Error('Select or run a process first');
  let val=$('stdinInput').value;
  $('stdinInput').value='';
  await api('/api/task/'+selected+'/input','POST',{input:val});
  await refresh();
});

let busy=false;
async function refresh(){
  if(busy)return;busy=true;
  try{
    let s=await api('/api/status');
    if(!s)return;
    let running=s.tasks.filter(x=>x.running).length;
    $('taskCount').textContent=`${running} Running`;
    let activeTask=s.tasks.find(x=>x.id===selected);
    $('termTarget').textContent=activeTask ? `${activeTask.file} (${activeTask.status})` : 'No process selected';

    let snap=JSON.stringify({tasks:s.tasks,selected});
    if(snap!==lastTasksJson){
      lastTasksJson=snap;
      $('tasks').replaceChildren();
      for(let t of s.tasks){
        let d=row($('tasks'),`${t.file} | PID ${t.pid} | ${t.status} | Up: ${fmtUp(t.uptime)} | ${t.ram} MB`,t.id===selected);
        d.append(
          button('Console',async()=>{selected=t.id;lastTasksJson='';lastLogText='';await refresh();$('stdinInput').focus()}),
          button('Stop',async()=>{await api('/api/task/'+t.id+'/stop','POST');lastTasksJson='';await refresh();toast('Stopped')},'danger'),
          button('Restart',async()=>{selected=(await api('/api/task/'+t.id+'/restart','POST')).id;lastTasksJson='';lastLogText='';await refresh();toast('Restarted')},'share')
        );
      }
    }
    if(selected){
      let lg=(await api('/api/log/'+selected)).log;
      if(lg!==lastLogText){
        lastLogText=lg;
        let box=$('log'),bottom=box.scrollHeight-box.scrollTop-box.clientHeight<40;
        box.textContent=lg||'(Waiting for output...)';
        if(bottom)box.scrollTop=box.scrollHeight;
      }
    }
  }finally{busy=false}
}

loadFiles();refresh();
setInterval(()=>refresh().catch(()=>{}),1500);
</script></body></html>'''

HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>XNS HOST // ADMIN</title>
<style>''' + BASE_CSS + r'''
  main{display:grid;grid-template-columns:360px 1fr;align-items:start}
  @media(max-width:880px){main{display:block}}
  #auth{max-width:420px;margin:70px auto;text-align:center;padding:32px 26px}
  #auth input,#auth button{width:100%;margin-top:10px}

  .modal-bg{
    position:fixed;inset:0;background:rgba(2,5,11,0.85);
    display:flex;align-items:center;justify-content:center;z-index:999;padding:12px;overflow-y:auto;
  }
  .modal-card{max-width:460px;width:100%;padding:22px;margin:auto}
  .modal-wide{max-width:880px;width:100%;padding:22px;margin:auto;max-height:92vh;overflow-y:auto}
  .share-box{display:flex;gap:8px;margin:14px 0}
  .share-box input{flex:1;font-size:13px;color:#34f5c5}

  .stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
  .stat-box{
    background:rgba(6,12,22,0.88);border:1px solid rgba(52,245,197,0.22);
    border-radius:14px;padding:12px 14px;text-align:center;
  }
  .stat-box .num{font-size:20px;font-weight:800;color:#34f5c5}
  .stat-box .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:0.8px}

  .user-card{
    background:rgba(7,13,24,0.88);border:1px solid rgba(120,175,215,0.2);
    border-radius:14px;padding:14px;margin-bottom:12px;
  }
  .user-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
  .user-title{font-size:16px;font-weight:700;color:#fff;display:flex;align-items:center;gap:8px}
</style>
</head>
<body>
<div id="toast"></div>

<header class="glass-card">
  <div class="brand">
    {{ logo|safe }}
    <div>
      <h1>XNS HOST</h1>
      <div class="sub">{{ request.host_url }}</div>
    </div>
  </div>
  <div class="meters">
    <div class="meter">
      <div class="meter-top"><span>CPU</span><span id="cpuTxt">0%</span></div>
      <div class="meter-bar"><div class="meter-fill" id="cpuBar" style="width:0%"></div></div>
    </div>
    <div class="meter">
      <div class="meter-top"><span>RAM</span><span id="ramTxt">0%</span></div>
      <div class="meter-bar"><div class="meter-fill" id="ramBar" style="width:0%"></div></div>
    </div>
    <div class="meter">
      <div class="meter-top"><span>DISK</span><span id="diskTxt">0%</span></div>
      <div class="meter-bar"><div class="meter-fill" id="diskBar" style="width:0%"></div></div>
    </div>
    <button id="btnAllStats" class="purple" hidden onclick="openAllStats()">📊 Show All Stats</button>
  </div>
</header>

<section id="auth" class="glass-card">
  <div style="margin-bottom:10px">{{ logo|safe }}</div>
  <h2 style="justify-content:center">Admin Login</h2>
  <input id="pw" type="password" placeholder="Enter admin password">
  <button id="login" class="primary" style="padding:12px">Unlock Panel</button>
</section>

<main id="panel" hidden>
  <div>
    <section class="glass-card">
      <h2>Projects & Access</h2>
      <div class="row-inputs">
        <input id="pn" placeholder="Project name (e.g. client1)">
        <input id="ppw" type="password" placeholder="Assign project password">
      </div>
      <button id="create" class="primary" style="width:100%;margin-top:8px;padding:11px">+ Create & Lock Project</button>
      <div id="projects" style="margin-top:12px"></div>
    </section>
  </div>

  <div>
    <section class="glass-card">
      <h2 id="title">File Manager</h2>
      <div class="row-inputs">
        <input type="file" id="upload" multiple>
        <button id="up" class="primary">Upload / Replace</button>
        <button id="new">+ New File</button>
      </div>
      <div id="files" style="margin-top:10px"></div>
      <div id="edit" hidden style="margin-top:14px">
        <input id="fn" placeholder="Filename (e.g. index.html or bot.py)" style="width:100%">
        <textarea id="content" placeholder="Write code here..."></textarea>
        <button id="save" class="primary">Save File</button>
        <button onclick="$('edit').hidden=true">Close Editor</button>
      </div>
    </section>

    <section class="glass-card">
      <h2>Admin Shell Command</h2>
      <div class="row-inputs">
        <input id="cmd" placeholder="pip install requests / npm install">
        <button id="exec" class="primary">Run Command</button>
      </div>
    </section>

    <section class="glass-card">
      <h2>All Running Tasks</h2>
      <div id="tasks"></div>

      <h2 style="margin-top:18px">Interactive Live Terminal (Send Input & Logs)</h2>
      <div class="term-wrap">
        <div class="term-head">
          <div class="dots"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
          <span id="adminTermTarget">No process selected</span>
        </div>
        <pre id="log">Select a running task to view logs or send stdin input...</pre>
        <div class="stdin-bar">
          <span class="stdin-prompt">&gt;_</span>
          <input id="adminStdinInput" placeholder="Type input for running script & press Enter...">
          <button id="adminSendStdin" class="primary">Send</button>
        </div>
      </div>
    </section>
  </div>
</main>

<!-- Share Link Modal -->
<div id="shareModal" class="modal-bg" hidden onclick="if(event.target===this)this.hidden=true">
  <div class="glass-card modal-card">
    <h2>Assign & Share Project</h2>
    <p style="color:var(--muted);font-size:13px;margin:0">
      Share this URL for <b style="color:#fff" id="shareProjName"></b>. Opening this link will require the assigned password:
    </p>
    <div class="share-box">
      <input id="shareUrlInput" readonly>
      <button class="primary" onclick="copyShareUrl()">Copy</button>
    </div>
    <div style="display:flex;justify-content:flex-end;gap:8px">
      <button class="share" onclick="window.open($('shareUrlInput').value,'_blank')">Open Link ↗</button>
      <button onclick="$('shareModal').hidden=true">Close</button>
    </div>
  </div>
</div>

<!-- SHOW ALL STATS MODAL -->
<div id="allStatsModal" class="modal-bg" hidden onclick="if(event.target===this)closeAllStats()">
  <div class="glass-card modal-wide">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px">
      <h2 style="margin:0">Global Live Activity & User Stats</h2>
      <button class="danger" onclick="closeAllStats()">✕ Close</button>
    </div>
    <div class="stat-grid" id="globalCards"></div>
    <div id="allUsersList"></div>
  </div>
</div>

<!-- INSPECT USER / PROJECT LIVE CONSOLE + STDIN + FILES + UPTIME + KILL MODAL -->
<div id="inspectModal" class="modal-bg" hidden onclick="if(event.target===this)closeInspect()">
  <div class="glass-card modal-wide">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px">
      <div>
        <h2 style="margin:0" id="inspectTitle">User Inspector</h2>
        <div style="font-size:12px;color:var(--muted)" id="inspectSub">Live Interactive Console, Running Files, Uptime & Downloads</div>
      </div>
      <button class="danger" onclick="closeInspect()">✕ Close</button>
    </div>

    <h2 style="margin-top:10px">Running Processes & Uptime</h2>
    <div id="inspectTasks"></div>

    <h2 style="margin-top:16px">Live Interactive Console</h2>
    <div class="term-wrap">
      <div class="term-head">
        <div class="dots"><i style="background:#ff5f56"></i><i style="background:#ffbd2e"></i><i style="background:#27c93f"></i></div>
        <span id="inspectTermTarget">Inspector Console</span>
      </div>
      <pre id="inspectLog" style="height:210px">Select "Console" on any process...</pre>
      <div class="stdin-bar">
        <span class="stdin-prompt">&gt;_</span>
        <input id="inspectStdinInput" placeholder="Send input directly to this user's running script...">
        <button id="inspectSendStdin" class="primary">Send</button>
      </div>
    </div>

    <h2 style="margin-top:16px">Uploaded & Executed Files (Download / View Code)</h2>
    <div id="inspectFiles"></div>

    <div id="inspectCodeBox" hidden style="margin-top:12px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
        <span style="font-size:12px;color:var(--accent);font-weight:700" id="inspectCodeName"></span>
        <button onclick="$('inspectCodeBox').hidden=true">Hide Code</button>
      </div>
      <pre id="inspectCodeContent" style="height:200px"></pre>
    </div>
  </div>
</div>

<script>
const $=id=>document.getElementById(id);
let csrf={{csrf|tojson}},project='',selected='',editingProject='',lastTasksJson='',lastLogText='';
let statsOpen=false,inspectProj='',inspectTaskId='',lastInspectLog='';
const enc=encodeURIComponent;

function fmtUp(s){
  let h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=s%60;
  return (h?h+'h ':'')+(m||h?m+'m ':'')+sec+'s';
}

function toast(t){
  const el=$('toast');el.textContent=t;el.classList.add('show');
  clearTimeout(el._t);el._t=setTimeout(()=>el.classList.remove('show'),2600);
}

async function api(url,method='GET',body){
  let headers={'X-CSRF':csrf};
  if(body&&!(body instanceof FormData)){
    headers['Content-Type']='application/json';
    body=JSON.stringify(body);
  }
  let r=await fetch(url,{method,headers,body});
  let d=await r.json();
  if(!r.ok)throw Error(d.error||r.status);
  return d;
}

function act(fn){return async()=>{try{await fn()}catch(e){toast(e.message)}}}
function button(label,fn,cls=''){
  let b=document.createElement('button');b.textContent=label;if(cls)b.className=cls;b.onclick=act(fn);return b;
}
function row(box,label,isActive=false){
  let d=document.createElement('div');d.className='line'+(isActive?' active':'');
  let s=document.createElement('span');s.textContent=label;d.append(s);box.append(d);return d;
}
function requireProject(){
  if(!project)throw Error('Create or select a project first');
  return enc(project);
}

function openShareModal(p){
  const url=window.location.origin+'/p/'+enc(p);
  $('shareProjName').textContent=p;
  $('shareUrlInput').value=url;
  $('shareModal').hidden=false;
}

function copyShareUrl(){
  const inp=$('shareUrlInput');inp.select();
  navigator.clipboard?.writeText(inp.value);
  toast('Copied link: '+inp.value);
}

// ===== SHOW ALL STATS & INSPECTOR LOGIC =====
async function openAllStats(){
  statsOpen=true;
  $('allStatsModal').hidden=false;
  await refreshAllStats();
}
function closeAllStats(){
  statsOpen=false;
  $('allStatsModal').hidden=true;
}

async function openInspect(pname){
  inspectProj=pname;
  inspectTaskId='';
  lastInspectLog='';
  $('inspectCodeBox').hidden=true;
  $('inspectTitle').textContent='User Inspector // '+pname;
  $('inspectModal').hidden=false;
  await refreshInspect();
}
function closeInspect(){
  inspectProj='';
  inspectTaskId='';
  $('inspectModal').hidden=true;
}

$('inspectStdinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('inspectSendStdin').click()});
$('inspectSendStdin').onclick=act(async()=>{
  if(!inspectTaskId)throw Error('Select a running process first');
  let val=$('inspectStdinInput').value;
  $('inspectStdinInput').value='';
  await api('/api/task/'+inspectTaskId+'/input','POST',{input:val});
  await refreshInspect();
});

async function refreshAllStats(){
  if(!statsOpen && !inspectProj)return;
  let data=await api('/api/all_stats');

  if(statsOpen){
    $('globalCards').innerHTML=`
      <div class="stat-box"><div class="num">${data.active_users} / ${data.total_projects}</div><div class="lbl">Active Users</div></div>
      <div class="stat-box"><div class="num">${data.total_running}</div><div class="lbl">Running Scripts</div></div>
      <div class="stat-box"><div class="num">${data.cpu}%</div><div class="lbl">Server CPU</div></div>
      <div class="stat-box"><div class="num">${data.ram}%</div><div class="lbl">Server RAM</div></div>
    `;
    const list=$('allUsersList');
    list.replaceChildren();
    if(!data.projects.length){
      list.innerHTML='<div style="color:var(--muted);text-align:center;padding:20px">No projects created yet.</div>';
    }
    for(let pr of data.projects){
      let card=document.createElement('div');
      card.className='user-card';
      let badge=pr.running_count>0
        ? `<span class="badge-live">● ${pr.running_count} ACTIVE · ${pr.total_ram} MB</span>`
        : `<span class="badge-idle">IDLE · ${pr.file_count} Files</span>`;

      let head=document.createElement('div');
      head.className='user-head';
      head.innerHTML=`<div class="user-title">${pr.name} ${badge}</div>`;
      let viewBtn=button('👁 View Console & Files',()=>openInspect(pr.name),'primary');
      head.append(viewBtn);
      card.append(head);

      let runningList=pr.tasks.filter(t=>t.running);
      if(runningList.length){
        for(let t of runningList){
          let r=row(card,`▶ ${t.file}  |  Uptime: ${fmtUp(t.uptime)}  |  RAM: ${t.ram} MB  |  PID: ${t.pid}`,true);
          if(t.is_file){
            r.append(button('⬇ Download',()=>window.open('/download/'+enc(pr.name)+'/'+t.file.split('/').map(enc).join('/')),'share'));
          }
          r.append(
            button('👁 View',async()=>{await openInspect(pr.name);inspectTaskId=t.id;lastInspectLog='';await refreshInspect()}),
            button('Kill',async()=>{
              await api('/api/task/'+t.id+'/stop','POST');
              toast('Killed '+t.file);
              await refreshAllStats();
            },'danger')
          );
        }
      }else{
        let empty=document.createElement('div');
        empty.style.cssText='font-size:12.5px;color:var(--muted);padding:4px 2px';
        empty.textContent=pr.file_count ? `No active scripts running (${pr.file_count} files uploaded)` : 'Empty project folder';
        card.append(empty);
      }
      list.append(card);
    }
  }

  if(inspectProj){
    let pr=data.projects.find(x=>x.name===inspectProj);
    if(!pr){
      closeInspect();
      toast('Project no longer exists');
      return;
    }
    await renderInspectData(pr);
  }
}

async function refreshInspect(){
  if(!inspectProj)return;
  let data=await api('/api/all_stats');
  let pr=data.projects.find(x=>x.name===inspectProj);
  if(pr)await renderInspectData(pr);
}

async function renderInspectData(pr){
  const tBox=$('inspectTasks');
  tBox.replaceChildren();
  if(!inspectTaskId && pr.tasks.length){
    let activeOne=pr.tasks.find(x=>x.running)||pr.tasks[0];
    inspectTaskId=activeOne.id;
  }
  let curT=pr.tasks.find(x=>x.id===inspectTaskId);
  $('inspectTermTarget').textContent=curT ? `${pr.name} / ${curT.file} (${curT.status})` : 'No process selected';

  if(!pr.tasks.length){
    tBox.innerHTML='<div style="color:var(--muted);font-size:13px">No processes started in this project yet.</div>';
    $('inspectLog').textContent='No active or past task logs available.';
  }else{
    for(let t of pr.tasks){
      let statusTxt=t.running ? `🟢 Running · Uptime: ${fmtUp(t.uptime)} (since ${t.started_at})` : `🔴 ${t.status}`;
      let r=row(tBox,`${t.file}  |  ${statusTxt}  |  RAM: ${t.ram} MB`,t.id===inspectTaskId);
      r.append(
        button('Console',async()=>{inspectTaskId=t.id;lastInspectLog='';await refreshInspect();$('inspectStdinInput').focus()}),
        button('Kill',async()=>{
          await api('/api/task/'+t.id+'/stop','POST');
          toast('Process killed');
          await refreshInspect();
        },'danger'),
        button('Restart',async()=>{
          inspectTaskId=(await api('/api/task/'+t.id+'/restart','POST')).id;
          lastInspectLog='';
          toast('Process restarted');
          await refreshInspect();
        },'share')
      );
    }
    if(inspectTaskId){
      try{
        let lg=(await api('/api/log/'+inspectTaskId)).log;
        if(lg!==lastInspectLog){
          lastInspectLog=lg;
          let box=$('inspectLog'),bottom=box.scrollHeight-box.scrollTop-box.clientHeight<40;
          box.textContent=lg||'(No output yet...)';
          if(bottom)box.scrollTop=box.scrollHeight;
        }
      }catch(e){}
    }
  }

  const fBox=$('inspectFiles');
  fBox.replaceChildren();
  if(!pr.files.length){
    fBox.innerHTML='<div style="color:var(--muted);font-size:13px">No files uploaded in this project.</div>';
  }else{
    let pEnc=enc(pr.name);
    for(let f of pr.files){
      let nEnc=f.name.split('/').map(enc).join('/');
      let r=row(fBox,`${f.name} · ${f.size} B`);
      r.append(
        button('View Code',async()=>{
          let res=await api('/api/file/'+pEnc+'/'+nEnc);
          $('inspectCodeName').textContent=pr.name+' / '+f.name;
          $('inspectCodeContent').textContent=res.content;
          $('inspectCodeBox').hidden=false;
        }),
        button('⬇ Download',()=>window.open('/download/'+pEnc+'/'+nEnc),'primary')
      );
    }
  }
}

async function load(){
  let ps=await api('/api/projects');
  $('projects').replaceChildren();
  if(!ps.includes(project))project=ps[0]||'';
  for(let p of ps){
    let isSel=(p===project);
    let d=row($('projects'),(isSel?'● ':'')+p,isSel);
    d.append(
      button('Open',async()=>{project=p;$('edit').hidden=true;await load()}),
      button('👁 View',()=>openInspect(p),'purple'),
      button('Share',()=>openShareModal(p),'share'),
      button('Delete',async()=>{
        if(confirm('Delete '+p+'? All running tasks, API access & files will be permanently removed!')){
          await api('/api/projects/'+enc(p),'DELETE');
          lastTasksJson='';await load();await refresh();
          toast('Project & API access revoked');
        }
      },'danger')
    );
  }
  await files();
}

async function files(){
  $('files').replaceChildren();
  $('title').textContent='File Manager / '+(project||'No project selected');
  if(!project)return;
  let p=enc(project);
  for(let f of await api('/api/files/'+p)){
    let n=f.name.split('/').map(enc).join('/');
    let d=row($('files'),`${f.name} · ${f.size} B`);
    d.append(
      button('Edit',async()=>{
        let a=await api('/api/file/'+p+'/'+n);
        editingProject=project;$('fn').value=f.name;$('content').value=a.content;$('edit').hidden=false;
      }),
      button('Download',()=>window.open('/download/'+p+'/'+n)),
      button('Delete',async()=>{
        if(confirm('Delete '+f.name+'?')){await api('/api/file/'+p+'/'+n,'DELETE');await files();toast('Deleted')}
      },'danger')
    );
    if(/\.(py|js|sh)$/i.test(f.name)){
      d.append(button('▶ Run',async()=>{
        selected=(await api('/api/run','POST',{project,file:f.name})).id;
        lastTasksJson='';lastLogText='';await refresh();toast('Started '+f.name);
        $('adminStdinInput').focus();
      },'primary'));
    }
    if(/\.html?$/i.test(f.name)){
      d.append(button('Preview',()=>window.open('/hosted/'+p+'/'+n),'share'));
    }
  }
}

$('pw').addEventListener('keydown',e=>{if(e.key==='Enter')$('login').click()});
$('login').onclick=act(async()=>{
  csrf=(await api('/login','POST',{password:$('pw').value})).csrf;
  $('pw').value='';await init();
});

$('create').onclick=act(async()=>{
  let name=$('pn').value.trim(),password=$('ppw').value.trim();
  if(!name)throw Error('Enter project name');
  if(!password)throw Error('Set a password for this project');
  await api('/api/projects','POST',{name,password});
  project=name;$('pn').value='';$('ppw').value='';
  await load();toast('Project created & locked');
});

$('up').onclick=act(async()=>{
  let p=requireProject(),fd=new FormData();
  for(let f of $('upload').files)fd.append('files',f);
  if(!$('upload').files.length)throw Error('Select files first');
  await api('/api/files/'+p,'POST',fd);
  $('upload').value='';await files();toast('Upload / replace complete');
});

$('new').onclick=act(()=>{
  requireProject();editingProject=project;$('fn').value='';$('content').value='';$('edit').hidden=false;
});

$('save').onclick=act(async()=>{
  let n=$('fn').value.trim();
  if(!n)throw Error('Enter filename');
  await api('/api/file/'+enc(editingProject)+'/'+n.split('/').map(enc).join('/'),'POST',{content:$('content').value});
  await files();toast('File saved');
});

$('exec').onclick=act(async()=>{
  requireProject();let cmd=$('cmd').value.trim();
  if(!cmd)return;
  selected=(await api('/api/terminal','POST',{project,cmd})).id;
  $('cmd').value='';lastTasksJson='';lastLogText='';await refresh();toast('Command executed');
});

$('adminStdinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('adminSendStdin').click()});
$('adminSendStdin').onclick=act(async()=>{
  if(!selected)throw Error('Select or run a process first');
  let val=$('adminStdinInput').value;
  $('adminStdinInput').value='';
  await api('/api/task/'+selected+'/input','POST',{input:val});
  await refresh();
});

let busy=false;
async function refresh(){
  if(busy)return;busy=true;
  try{
    let s=await api('/api/status');
    $('cpuTxt').textContent=s.cpu+'%'; $('cpuBar').style.width=s.cpu+'%';
    $('ramTxt').textContent=s.ram+'%'; $('ramBar').style.width=s.ram+'%';
    $('diskTxt').textContent=s.disk+'%'; $('diskBar').style.width=s.disk+'%';

    let activeTask=s.tasks.find(x=>x.id===selected);
    $('adminTermTarget').textContent=activeTask ? `${activeTask.project} / ${activeTask.file} (${activeTask.status})` : 'No process selected';

    let snap=JSON.stringify({tasks:s.tasks,selected});
    if(snap!==lastTasksJson){
      lastTasksJson=snap;
      $('tasks').replaceChildren();
      for(let t of s.tasks){
        let d=row($('tasks'),`${t.project} / ${t.file} | PID ${t.pid} | ${t.status} | Up: ${fmtUp(t.uptime)} | ${t.ram} MB`,t.id===selected);
        d.append(
          button('Console',async()=>{selected=t.id;lastTasksJson='';lastLogText='';await refresh();$('adminStdinInput').focus()}),
          button('Kill',async()=>{await api('/api/task/'+t.id+'/stop','POST');lastTasksJson='';await refresh();toast('Killed')},'danger'),
          button('Restart',async()=>{selected=(await api('/api/task/'+t.id+'/restart','POST')).id;lastTasksJson='';lastLogText='';await refresh();toast('Restarted')},'share')
        );
      }
    }
    if(selected){
      let lg=(await api('/api/log/'+selected)).log;
      if(lg!==lastLogText){
        lastLogText=lg;
        let box=$('log'),bottom=box.scrollHeight-box.scrollTop-box.clientHeight<40;
        box.textContent=lg||'(Waiting for output...)';
        if(bottom)box.scrollTop=box.scrollHeight;
      }
    }
    if(statsOpen || inspectProj){
      await refreshAllStats();
    }
  }finally{busy=false}
}

let timer;
async function init(){
  await load();
  $('auth').hidden=true;
  $('panel').hidden=false;
  $('btnAllStats').hidden=false;
  await refresh();
  if(!timer)timer=setInterval(()=>refresh().catch(e=>toast(e.message)),1500);
}
if(csrf)init().catch(e=>toast(e.message));
</script>
</body>
</html>'''

def start_auto_pinger(fallback_port):
    def _ping_loop():
        time.sleep(20)
        while True:
            try:
                ext_url = os.environ.get('RENDER_EXTERNAL_URL', '').strip().rstrip('/')
                if not ext_url:
                    ext_url = os.environ.get('APP_URL', '').strip().rstrip('/')
                target = (ext_url + '/ping') if ext_url else f'http://127.0.0.1:{fallback_port}/ping'

                req = urllib.request.Request(target, headers={'User-Agent': 'XNS-KeepAlive/1.0'})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp.read(64)
                print(f'[AUTO-PING] OK -> {target}')
            except Exception as ex:
                print(f'[AUTO-PING] Failed -> {ex}')
            time.sleep(480)

    t = threading.Thread(target=_ping_loop, daemon=True)
    t.start()

if __name__ == '__main__':
    if not STATE.exists():
        STATE.write_text(generate_password_hash('Xnshost2007'))
        try:
            os.chmod(STATE, 0o600)
        except Exception:
            pass

    host = os.environ.get('XNS_BIND', '0.0.0.0')

    if 'PORT' in os.environ or 'RENDER' in os.environ:
        port = int(os.environ.get('PORT', 10000))
        start_auto_pinger(port)
        print(f'Running on Cloud/Render HTTP port {port} | Admin Password: Xnshost2007')
        app.config['SESSION_COOKIE_SECURE'] = False
        app.run(host=host, port=port, threaded=True, debug=False)
    else:
        lan = '127.0.0.1'
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(('8.8.8.8', 80))
                lan = sock.getsockname()[0]
        except OSError:
            pass

        public = None
        try:
            with urllib.request.urlopen('https://api.ipify.org', timeout=4) as response:
                public = str(ipaddress.IPv4Address(response.read(64).decode().strip()))
        except Exception:
            pass

        candidates = [int(os.environ['XNS_PORT'])] if 'XNS_PORT' in os.environ else [443, 8443, 8080]
        for port in candidates:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.bind((host, port))
                break
            except OSError:
                continue
        else:
            sys.exit('No available port. Set XNS_PORT to another port.')

        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from datetime import datetime, timedelta, timezone

        domain = os.environ.get('XNS_DOMAIN', '').strip()
        names = [x509.DNSName('localhost')] + [
            x509.IPAddress(ipaddress.ip_address(a))
            for a in sorted(set(filter(None, ['127.0.0.1', lan, public])))
        ]
        if domain:
            names.append(x509.DNSName(domain))

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain or lan)])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .sign(key, hashes.SHA256())
        )

        certpath = ROOT.parent / '.xns_cert.pem'
        keypath = ROOT.parent / '.xns_key.pem'
        certpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        fd = os.open(str(keypath), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()
            ))

        suffix = '' if port == 443 else ':' + str(port)
        print('Admin Panel Password: Xnshost2007')
        print('Local: https://127.0.0.1' + suffix)
        print('LAN: https://' + lan + suffix)
        if public:
            print('Public (if reachable): https://' + public + suffix)
        if domain:
            print('Domain (DNS must point to VPS): https://' + domain + suffix)

        app.config['SESSION_COOKIE_SECURE'] = True
        app.run(host=host, port=port, ssl_context=(str(certpath), str(keypath)), threaded=True, debug=False)
