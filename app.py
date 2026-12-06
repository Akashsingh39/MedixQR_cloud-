from gridfs import GridFS
from werkzeug.utils import secure_filename
from flask import Flask,request,render_template_string,redirect,url_for,session,abort,send_file
from werkzeug.security import generate_password_hash,check_password_hash
from cryptography.fernet import Fernet
import os,secrets,io,json,qrcode
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from bson import ObjectId
from dotenv import load_dotenv
from pathlib import Path
app=Flask(__name__)
base=Path(__file__).parent
load_dotenv(base/'.env')
keyfile=base/'.key'
key=os.environ.get('FERNET_KEY')
if not key:
 if not keyfile.exists(): keyfile.write_bytes(Fernet.generate_key()); keyfile.chmod(0o600)
 key=keyfile.read_text().strip()
cipher=Fernet(key.encode()); app.secret_key=os.environ.get('SECRET_KEY') or key
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.environ.get('HTTPS_ONLY')=='1')
client=MongoClient(os.environ['MONGO_URI'],serverSelectionTimeoutMS=10000)
client.admin.command('ping')
users=client['medixqr']['users']

fs = GridFS(client['medixqr'], collection='medical_documents')
app.config['MAX_CONTENT_LENGTH'] = 6 * 1024 * 1024

ALLOWED_TYPES = {
    'pdf': 'application/pdf',
    'jpg': 'image/jpeg',
    'jpeg': 'image/jpeg',
    'png': 'image/png'
}

users.create_index('email',unique=True)
users.create_index('token',unique=True,partialFilterExpression={'token':{'$type':'string'}})
fields={'name':'Full name','blood':'Blood group','allergies':'Allergies','conditions':'Medical conditions','medications':'Current medications','contact':'Emergency contact name and phone'}
def user():
 uid=session.get('uid')
 return users.find_one({'_id':ObjectId(uid)}) if uid and ObjectId.is_valid(uid) else None
def profile(u):return json.loads(cipher.decrypt(u['profile'])) if u['profile'] else {}
def csrf():
 if 'csrf' not in session:session['csrf']=secrets.token_urlsafe(24)
 return session['csrf']
@app.before_request
def protect():
 if request.method=='POST' and not secrets.compare_digest(request.form.get('csrf',''),csrf()):abort(400)
@app.after_request
def headers(r):
 r.headers['Cache-Control']='no-store';r.headers['Referrer-Policy']='no-referrer';return r
T='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MedixQR | Medical information</title><style>*{box-sizing:border-box}body{margin:0;background:#f4f8fb;color:#18334b;font:16px system-ui,sans-serif}nav{display:flex;justify-content:space-between;align-items:center;padding:20px 6%;background:white;border-bottom:1px solid #dce7ed;gap:12px;flex-wrap:wrap}a{color:#087f83;text-decoration:none}nav a{margin-left:16px} .brand{font-size:25px;font-weight:800;color:#123b58} .brand b{color:#0b9995}main{max-width:1100px;margin:auto;padding:45px 22px}h1{font-size:clamp(32px,5vw,58px);line-height:1.08;margin:12px 0}h2{margin-top:0}p{line-height:1.65;color:#526b7b}.hero{display:grid;grid-template-columns:1.4fr 1fr;gap:35px;align-items:center;padding:35px 0}.card{background:white;border:1px solid #dce7ed;border-radius:20px;padding:26px;box-shadow:0 8px 28px #163c5810}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px;margin:25px 0}.btn,button{display:inline-block;background:#087f83;color:white;border:0;border-radius:10px;padding:13px 20px;font:inherit;font-weight:650;cursor:pointer}.secondary{background:#e6f3f3;color:#087f83}label{display:block;font-weight:600;margin:15px 0 6px}input,textarea{width:100%;padding:12px;border:1px solid #bdcdd6;border-radius:8px;font:inherit}textarea{min-height:65px}.tag{color:#087f83;font-weight:700;letter-spacing:1px;font-size:13px}.notice{background:#fff3d9;padding:14px;border-radius:10px;color:#79541b}.error{color:#a52424}footer{text-align:center;padding:25px;color:#607687}img{max-width:100%}.narrow{max-width:540px;margin:auto}dt{font-size:13px;color:#607687}dd{margin:5px 0 20px;font-size:20px;white-space:pre-wrap;overflow-wrap:anywhere}@media(max-width:700px){.hero,.grid{grid-template-columns:1fr}main{padding:20px 14px}.card{padding:18px;min-width:0}nav a{margin-left:8px}button{margin-bottom:5px}}</style></head><body><nav><a class="brand" href="/">✚ Medix<b>QR</b></a><div><a href="/">Home</a>{% if logged %}<a href="/dashboard">Dashboard</a><a href="/documents">Medical Documents</a><form action="/logout" method="post" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}"><button class="secondary">Logout</button></form>{% else %}<a href="/login">Login</a><a href="/signup">Register</a>{% endif %}</div></nav><main>BODY</main><footer>MedixQR · Academic prototype · Not for clinical use</footer></body></html>'''
def page(body,**kw):return render_template_string(T.replace('BODY',body),logged=bool(session.get('uid')),csrf=csrf(),**kw)
@app.route('/')
def home():return page('''<section class="hero"><div><span class="tag">MEDICAL INFORMATION, SIMPLIFIED</span><h1>Critical health information.<br>One scan away.</h1><p>Build a personal emergency medical profile and share it using a personalized QR code.</p><a class="btn" href="/signup">Create your profile →</a> <a class="btn secondary" href="/login">Sign in</a></div><div class="card"><span class="tag">EMERGENCY HEALTH CARD · SAMPLE</span><h2 style="margin-top:18px">Alex Morgan</h2><p>Blood group: O+<br>Allergies: Example only<br>Emergency contact: Demo</p><hr><p>✚ Your essential information, ready to share.</p></div></section><div class="grid"><div class="card"><h2>Personal QR</h2><p>Generate a scannable link to your selected emergency information.</p></div><div class="card"><h2>Encrypted storage</h2><p>Profile data is encrypted in the cloud database.</p></div><div class="card"><h2>Accessible design</h2><p>A simple interface for patients and emergency responders.</p></div></div><p class="notice">Academic demonstration. Use fictional information only. EHR integration is a future development goal.</p>''')
@app.route('/<mode>',methods=['GET','POST'])
def auth(mode):
 if mode not in ('login','signup'):abort(404)
 error=''
 if request.method=='POST':
  email=request.form.get('email','').strip().lower();pw=request.form.get('password','')
  if True:
   if mode=='signup':
    if len(pw)<8 or '@' not in email:error='Enter a valid email and at least 8 password characters.'
    else:
     try:users.insert_one({'email':email,'password':generate_password_hash(pw),'profile':None,'token':None});return redirect('/login')
     except DuplicateKeyError:error='Account already exists.'
   else:
    u=users.find_one({'email':email})
    if u and check_password_hash(u['password'],pw):session.clear();session['uid']=str(u['_id']);return redirect('/dashboard')
    error='Invalid credentials.'
 return page('''<div class="card narrow"><h2>{{heading}}</h2><p class="error">{{error}}</p><form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><label>Email</label><input type="email" name="email" required><label>Password</label><input type="password" name="password" required minlength="8"><p><button>{{heading}}</button></p></form></div>''',heading='Create account' if mode=='signup' else 'Sign in',error=error)
@app.post('/logout')
def logout():session.clear();return redirect('/')
@app.route('/dashboard',methods=['GET','POST'])
def dashboard():
 u=user()
 if not u:return redirect('/login')
 if request.method=='POST':
  action=request.form.get('action'); token=u['token']
  if True:
   if action=='revoke':users.update_one({'_id':u['_id']},{'$set':{'token':None}})
   elif action=='share':
    if u['profile']:users.update_one({'_id':u['_id']},{'$set':{'token':secrets.token_urlsafe(24)}})
   else:
    p={k:request.form.get(k,'')[:500] for k in fields};users.update_one({'_id':u['_id']},{'$set':{'profile':cipher.encrypt(json.dumps(p).encode())}})
  return redirect('/dashboard')
 return page('''<span class="tag">PATIENT DASHBOARD</span><h1>Your health profile</h1><div class="grid"><div class="card"><h2>Medical information</h2><form method="post"><input type="hidden" name="csrf" value="{{csrf}}">{% for k,label in fields.items() %}<label for="{{k}}">{{label}}</label><textarea id="{{k}}" name="{{k}}">{{p.get(k,'')}}</textarea>{% endfor %}<p><button>Save profile</button></p></form></div><div class="card"><h2>Emergency QR code</h2><p class="notice">Anyone with this QR link can view all saved fields. Use fictional data only.</p>{% if token %}<img width="240" src="/qr" alt="Emergency profile QR code"><p><a href="/emergency/{{token}}">Open emergency profile</a> · <a href="/qr?download=1">Download QR</a></p>{% endif %}<form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><button name="action" value="share" {% if not p %}disabled{% endif %}>Generate / replace QR</button> {% if token %}<button class="secondary" name="action" value="revoke">Revoke</button>{% endif %}</form><p>Save your profile before generating a QR code.</p></div></div>''',fields=fields,p=profile(u),token=u['token'])
@app.get('/qr')
def qr():
 u=user()
 if not u or not u['token']:abort(404)
 link=(os.environ.get('PUBLIC_BASE_URL') or request.host_url).rstrip('/')+'/emergency/'+u['token']; b=io.BytesIO();qrcode.make(link).save(b,format='PNG');b.seek(0);return send_file(b,mimetype='image/png',as_attachment=request.args.get('download')=='1',download_name='medixqr.png')
@app.get('/emergency/<token>')
def emergency(token):
 u=users.find_one({'token':token})
 if not u:abort(404)
 return page('''<div class="card narrow"><span class="tag">EMERGENCY MEDICAL PROFILE</span><h2>Patient information</h2><p class="notice">Self-reported demonstration data; not medically verified.</p><dl>{% for k,label in fields.items() %}<dt>{{label}}</dt><dd>{{p.get(k) or 'Not provided'}}</dd>{% endfor %}</dl></div>''',fields=fields,p=profile(u))

@app.route('/documents', methods=['GET', 'POST'])
def documents():
    u = user()
    if not u:
        return redirect('/login')

    error = ''

    if request.method == 'POST':
        f = request.files.get('file')

        if not f or not f.filename:
            error = 'Please select a file.'
        else:
            name = secure_filename(f.filename)
            ext = name.rsplit('.', 1)[-1].lower()
            data = f.read(5 * 1024 * 1024 + 1)

            valid = (
                (ext == 'pdf' and data.startswith(b'%PDF-'))
                or (ext in ('jpg', 'jpeg') and data.startswith(bytes.fromhex('ffd8ff')))
                or (ext == 'png' and data.startswith(bytes.fromhex('89504e470d0a1a0a')))
            )

            if len(data) > 5 * 1024 * 1024:
                error = 'Maximum file size is 5 MB.'
            elif not name or ext not in ALLOWED_TYPES or not valid:
                error = 'Invalid PDF or image file.'
            else:
                fs.put(
                    cipher.encrypt(data),
                    filename=name,
                    metadata={
                        'owner': str(u['_id']),
                        'mime': ALLOWED_TYPES[ext]
                    }
                )
                return redirect('/documents')

    files = list(fs.find({
        'metadata.owner': str(u['_id'])
    }).sort('uploadDate', -1))

    return page(""" 
    <span class="tag">MEDICAL DOCUMENTS</span>
    <h1>Your Medical Reports</h1>

    <div class="card">
        <h2>Upload Medical Report</h2>
        <p>Upload PDF reports, prescriptions and medical images.</p>
        <p class="error">{{error}}</p>

        <form method="post" enctype="multipart/form-data">
            <input type="hidden" name="csrf" value="{{csrf}}">

            <div style="border:2px dashed #087f83;
                        border-radius:15px;
                        padding:30px;
                        background:#f4fafa;
                        text-align:center;">

                <h2>Upload PDF or Image</h2>

                <input type="file" name="file"
                       accept=".pdf,.jpg,.jpeg,.png"
                       required>

                <p>PDF, JPG, JPEG, PNG | Max 5 MB</p>
                <button>Upload Document</button>
            </div>
        </form>
    </div>

    <h2 style="margin-top:30px;">Uploaded Documents</h2>

    <div class="grid">
        {% for f in files %}
        <div class="card">

            {% if f.metadata.mime.startswith('image/') %}
            <img src="/documents/view/{{f._id}}"
                 style="width:100%;height:180px;
                        object-fit:contain;
                        border-radius:10px;"
                 alt="Medical image">
            {% else %}
            <div style="font-size:65px;text-align:center;">
                &#128196;
            </div>
            {% endif %}

            <h3 style="overflow-wrap:anywhere;">
                {{f.filename}}
            </h3>

            <p>{{f.upload_date.strftime('%d %B %Y')}}</p>

            <a class="btn"
               href="/documents/view/{{f._id}}"
               target="_blank"
               rel="noopener noreferrer">View</a>

            <a class="btn secondary"
               href="/documents/view/{{f._id}}?download=1">
               Download
            </a>

            <form method="post"
                  action="/documents/delete/{{f._id}}"
                  onsubmit="return confirm('Delete this document?')">

                <input type="hidden" name="csrf" value="{{csrf}}">

                <p>
                    <button style="background:#c0392b;">
                        Delete
                    </button>
                </p>
            </form>
        </div>
        {% else %}
        <div class="card">
            <p>No documents uploaded yet.</p>
        </div>
        {% endfor %}
    </div>

    <p class="notice">
        Your documents are private. Use fictional medical data only.
    </p>

    <a class="btn secondary" href="/dashboard">
        Back to Dashboard
    </a>
    """, files=files, error=error)


@app.get('/documents/view/<file_id>')
def view_document(file_id):
    u = user()

    if not u:
        return redirect('/login')

    if not ObjectId.is_valid(file_id):
        abort(404)

    f = fs.find_one({
        '_id': ObjectId(file_id),
        'metadata.owner': str(u['_id'])
    })

    if not f:
        abort(404)

    response = send_file(
        io.BytesIO(cipher.decrypt(f.read())),
        mimetype=f.metadata['mime'],
        download_name=f.filename,
        as_attachment=request.args.get('download') == '1'
    )

    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Content-Security-Policy'] = "sandbox; default-src 'none'"

    return response


@app.post('/documents/delete/<file_id>')
def delete_document(file_id):
    u = user()

    if not u:
        return redirect('/login')

    if not ObjectId.is_valid(file_id):
        abort(404)

    f = fs.find_one({
        '_id': ObjectId(file_id),
        'metadata.owner': str(u['_id'])
    })

    if not f:
        abort(404)

    fs.delete(ObjectId(file_id))
    return redirect('/documents')


@app.errorhandler(413)
def file_too_large(error):
    return page("""
        <div class="card">
            <h2>File too large</h2>
            <p>Please upload a file smaller than 5 MB.</p>
            <a class="btn" href="/documents">Try Again</a>
        </div>
    """), 413


if __name__=='__main__':app.run(host='0.0.0.0',port=int(os.environ.get("PORT",8000)))
