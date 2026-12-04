#!/usr/bin/env python3
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from pathlib import Path
import sqlite3, json, uuid, html
from datetime import datetime, timezone

BASE=Path(__file__).resolve().parent
DB=BASE/'data'/'lab.db'
HOST,PORT='127.0.0.1',8765
CASES=[
('F1','IDOR / BOLA','High','Access-control boundary','Compare synthetic identities using saved fixtures.'),
('F2','Login validation','High','Authentication checks','Review local mock login responses.'),
('F3','GraphQL exposure','Medium','API schema review','Inspect a saved schema snapshot.'),
('F4','File upload','High','Upload validation','Review harmless sample metadata.'),
('F5','Redirect validation','Medium','Redirect handling','Check a mock response for destination allowlisting.'),
('F6','XML parser safety','High','Parser configuration','Review parser settings and benign fixtures offline.'),
('F7','URL fetch boundary','High','Outbound request policy','Use only a controlled local canary fixture.'),
('F8','Idempotency','Medium','Duplicate request handling','Compare mock transaction identifiers only.'),
('F9','Mass assignment','High','Field allowlisting','Check a mock API with benign fields.'),
('F10','Proxy trust boundary','Medium','Forwarded header handling','Review trusted-proxy configuration.'),
('F11','Payment integrity','High','Payment workflow review','Use dry-run fixtures only; no real charges.'),
('F12','Cache policy','Medium','Cache behavior','Inspect local response headers only.')
]
def database():
    DB.parent.mkdir(parents=True,exist_ok=True)
    c=sqlite3.connect(DB)
    c.execute('CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY,case_id TEXT,status TEXT,trace_id TEXT UNIQUE,created_at TEXT)')
    c.commit()
    return c
def e(x): return html.escape(str(x),quote=True)
def page(title,body):
    return f'''<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)} · LAB.LOCAL</title><link rel="stylesheet" href="/static/style.css"><header><a class="brand" href="/">LAB<span>.</span>LOCAL</a><nav><a href="/">Kontroller</a> · <a href="/report">Raporlar</a> · <a href="/export.json">JSON</a></nav></header><main>{body}</main><footer>Yalnızca yerel simülasyon · 127.0.0.1</footer><script src="/static/app.js"></script></html>'''
class Handler(BaseHTTPRequestHandler):
    def send(self,code,body,kind='text/html; charset=utf-8'):
        b=body.encode(); self.send_response(code); self.send_header('Content-Type',kind); self.send_header('Content-Length',str(len(b))); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'"); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        p=urlparse(self.path).path
        if p in ['/static/style.css','/static/app.js']:
            name=p.rsplit('/',1)[1]; return self.send(200,(BASE/'static'/name).read_text(), 'text/css' if name.endswith('.css') else 'application/javascript')
        if p=='/export.json':
            with database() as c: rows=c.execute('SELECT case_id,status,trace_id,created_at FROM runs ORDER BY id DESC').fetchall()
            return self.send(200,json.dumps([dict(zip(['case_id','status','trace_id','created_at'],r)) for r in rows],indent=2),'application/json')
        if p=='/report':
            with database() as c: rows=c.execute('SELECT case_id,status,trace_id,created_at FROM runs ORDER BY id DESC').fetchall()
            trs=''.join('<tr>'+''.join('<td>'+e(v)+'</td>' for v in r)+'</tr>' for r in rows) or '<tr><td>Henüz kayıt yok.</td></tr>'
            return self.send(200,page('Raporlar','<h1>Çalışma geçmişi</h1><div class="panel"><table>'+trs+'</table></div>'))
        if p.startswith('/case/'):
            cid=p.rsplit('/',1)[-1]; c=next((x for x in CASES if x[0]==cid),None)
            if not c:return self.send(404,page('Bulunamadı','<h1>Kontrol bulunamadı</h1>'))
            body=f'<h1>{e(c[1])}</h1><p>{e(c[3])}</p><div class="panel"><p>{e(c[4])}</p><form method="post" action="/run"><input type="hidden" name="case_id" value="{e(cid)}"><button>Yerel simülasyon kaydı oluştur</button></form><p class="notice">SIMULATED: yalnızca yerel kayıt oluşturulur; gerçek hedefe istek gönderilmez.</p></div>'
            return self.send(200,page(c[1],body))
        cards=''.join(f'<article class="case" data-severity="{e(c[2])}" data-search="{e((c[0]+" "+c[1]+" "+c[3]).lower())}"><small>{e(c[0])} · {e(c[2])}</small><h2>{e(c[1])}</h2><p>{e(c[3])}</p><a href="/case/{e(c[0])}">Kontrolü incele</a></article>' for c in CASES)
        body='<p class="eyebrow">LOCAL SECURITY WORKSPACE</p><h1>Kontrol et. Kaydet. Raporla.</h1><p class="notice">Bu sürüm gerçek hedefleri taramaz. Düğmeler yalnızca yerel simülasyon kaydı oluşturur.</p><div class="toolbar"><input id="search" placeholder="Kontrol ara"><select id="severity"><option value="">Tüm seviyeler</option><option>High</option><option>Medium</option></select></div><div class="grid">'+cards+'</div>'
        return self.send(200,page('Kontroller',body))
    def do_POST(self):
        if urlparse(self.path).path!='/run':return self.send(404,'Not found')
        n=int(self.headers.get('Content-Length','0'))
        if n>2048:return self.send(413,'Too large')
        cid=parse_qs(self.rfile.read(n).decode()).get('case_id',[''])[0]
        if cid not in [c[0] for c in CASES]:return self.send(400,'Invalid case')
        with database() as c:c.execute('INSERT INTO runs VALUES(NULL,?,?,?,?)',(cid,'SIMULATED',str(uuid.uuid4()),datetime.now(timezone.utc).isoformat()))
        self.send_response(303);self.send_header('Location','/case/'+cid);self.send_header('Content-Length','0');self.end_headers()
if __name__=='__main__':
    database().close()
    print(f'LAB.LOCAL: http://{HOST}:{PORT}')
    ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
