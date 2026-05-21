from flask import Flask
from flask import render_template
from flask import request
from flask import redirect
from flask import flash
from flask import send_file
from flask import abort

from flask_login import LoginManager
from flask_login import login_user
from flask_login import login_required
from flask_login import logout_user
from flask_login import current_user

from werkzeug.security import generate_password_hash
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from flask_talisman import Talisman

from models import db
from models import User
from models import SecureFile
from models import AuditLog

from encryption import encrypt_file
from encryption import decrypt_file

import os
import uuid
import hashlib

app = Flask(__name__)

# ==========================================
# CONFIG
# ==========================================
app.config['SECRET_KEY'] = 'SUPER_SECRET_KEY_2026'

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///secure_storage.db'

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

# ==========================================
# SECURITY HEADERS
# ==========================================
Talisman(app)

# ==========================================
# RATE LIMITING
# ==========================================
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

# ==========================================
# INIT
# ==========================================
db.init_app(app)

login_manager = LoginManager()

login_manager.init_app(app)

login_manager.login_view = 'login'

# ==========================================
# ALLOWED FILE TYPES
# ==========================================
ALLOWED_EXTENSIONS = {
    'txt',
    'pdf',
    'png',
    'jpg',
    'jpeg',
    'docx'
}

def allowed_file(filename):

    return (
        '.' in filename and
        filename.rsplit('.', 1)[1].lower()
        in ALLOWED_EXTENSIONS
    )

# ==========================================
# USER LOADER
# ==========================================
@login_manager.user_loader
def load_user(user_id):

    return User.query.get(int(user_id))

# ==========================================
# HOME
# ==========================================
@app.route('/')
def home():

    return redirect('/login')

# ==========================================
# REGISTER
# ==========================================
@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def register():

    if request.method == 'POST':

        username = request.form['username']

        email = request.form['email']

        password = request.form['password']

        existing_user = User.query.filter(
            (User.username == username) |
            (User.email == email)
        ).first()

        if existing_user:

            flash('User already exists')

            return redirect('/register')

        hashed_password = generate_password_hash(
            password
        )

        user = User(
            username=username,
            email=email,
            password=hashed_password,
            role='user'
        )

        db.session.add(user)

        db.session.commit()

        flash('Registration successful')

        return redirect('/login')

    return render_template('register.html')

# ==========================================
# LOGIN
# ==========================================
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():

    if request.method == 'POST':

        username = request.form['username']

        password = request.form['password']

        user = User.query.filter_by(
            username=username
        ).first()

        if not user:

            flash('Invalid credentials')

            return redirect('/login')

        if not check_password_hash(
            user.password,
            password
        ):

            flash('Invalid credentials')

            return redirect('/login')

        login_user(user)

        log = AuditLog(
            action='LOGIN',
            username=user.username
        )

        db.session.add(log)

        db.session.commit()

        flash('Login successful')

        return redirect('/dashboard')

    return render_template('login.html')

# ==========================================
# LOGOUT
# ==========================================
@app.route('/logout')
@login_required
def logout():

    log = AuditLog(
        action='LOGOUT',
        username=current_user.username
    )

    db.session.add(log)

    db.session.commit()

    logout_user()

    flash('Logged out successfully')

    return redirect('/login')

# ==========================================
# DASHBOARD
# ==========================================
@app.route('/dashboard')
@login_required
def dashboard():

    return render_template(
        'dashboard.html',
        user=current_user
    )

# ==========================================
# WEB UPLOAD
# ==========================================
@app.route('/web-upload', methods=['GET', 'POST'])
@login_required
def web_upload():

    if request.method == 'POST':

        if 'file' not in request.files:

            flash('No file selected')

            return redirect('/web-upload')

        uploaded_file = request.files['file']

        password = request.form['password']

        if uploaded_file.filename == '':

            flash('No selected file')

            return redirect('/web-upload')

        if not allowed_file(uploaded_file.filename):

            flash('File type not allowed')

            return redirect('/web-upload')

        original_filename = secure_filename(
            uploaded_file.filename
        )

        file_data = uploaded_file.read()

        encrypted_data, file_hash = encrypt_file(
            file_data,
            password
        )

        unique_filename = (
            str(uuid.uuid4()) +
            '.enc'
        )

        save_path = os.path.join(
            'encrypted_files',
            unique_filename
        )

        with open(save_path, 'wb') as f:

            f.write(encrypted_data)

        secure_file = SecureFile(
            filename=original_filename,
            stored_filename=unique_filename,
            sha256_hash=file_hash,
            user_id=current_user.id
        )

        db.session.add(secure_file)

        log = AuditLog(
            action='UPLOAD',
            filename=original_filename,
            username=current_user.username
        )

        db.session.add(log)

        db.session.commit()

        flash('Secure upload successful')

        return redirect('/files')

    return render_template('upload.html')

# ==========================================
# FILE LIST
# ==========================================
@app.route('/files')
@login_required
def files():

    if current_user.role == 'admin':

        files = SecureFile.query.all()

    else:

        files = SecureFile.query.filter_by(
            user_id=current_user.id
        ).all()

    return render_template(
        'files.html',
        files=files
    )

# ==========================================
# DOWNLOAD
# ==========================================
@app.route('/download/<int:file_id>')
@login_required
def download_file(file_id):

    secure_file = SecureFile.query.get_or_404(
        file_id
    )

    if (
        secure_file.user_id != current_user.id
        and
        current_user.role != 'admin'
    ):

        abort(403)

    path = os.path.join(
        'encrypted_files',
        secure_file.stored_filename
    )

    log = AuditLog(
        action='DOWNLOAD',
        filename=secure_file.filename,
        username=current_user.username
    )

    db.session.add(log)

    db.session.commit()

    return send_file(
        path,
        as_attachment=True,
        download_name=secure_file.filename + '.enc'
    )

# ==========================================
# DELETE
# ==========================================
@app.route('/delete/<int:file_id>')
@login_required
def delete_file(file_id):

    secure_file = SecureFile.query.get_or_404(
        file_id
    )

    if (
        secure_file.user_id != current_user.id
        and
        current_user.role != 'admin'
    ):

        abort(403)

    path = os.path.join(
        'encrypted_files',
        secure_file.stored_filename
    )

    if os.path.exists(path):

        os.remove(path)

    log = AuditLog(
        action='DELETE',
        filename=secure_file.filename,
        username=current_user.username
    )

    db.session.add(log)

    db.session.delete(secure_file)

    db.session.commit()

    flash('File deleted successfully')

    return redirect('/files')

# ==========================================
# DECRYPT
# ==========================================
@app.route('/decrypt/<int:file_id>', methods=['GET', 'POST'])
@login_required
def decrypt_uploaded_file(file_id):

    secure_file = SecureFile.query.get_or_404(
        file_id
    )

    if (
        secure_file.user_id != current_user.id
        and
        current_user.role != 'admin'
    ):

        abort(403)

    if request.method == 'POST':

        password = request.form['password']

        path = os.path.join(
            'encrypted_files',
            secure_file.stored_filename
        )

        with open(path, 'rb') as f:

            encrypted_data = f.read()

        try:

            decrypted_data = decrypt_file(
                encrypted_data,
                password
            )

            os.makedirs(
                'decrypted_files',
                exist_ok=True
            )

            output_path = os.path.join(
                'decrypted_files',
                secure_file.filename
            )

            with open(output_path, 'wb') as f:

                f.write(decrypted_data)

            calculated_hash = hashlib.sha256(
                decrypted_data
            ).hexdigest()

            if calculated_hash != secure_file.sha256_hash:

                flash('Integrity verification failed')

                return redirect('/files')

            log = AuditLog(
                action='DECRYPT',
                filename=secure_file.filename,
                username=current_user.username
            )

            db.session.add(log)

            db.session.commit()

            flash('File decrypted successfully')

            return send_file(
                output_path,
                as_attachment=True
            )

        except Exception:

            flash('Invalid password')

            return redirect('/files')

    return render_template(
        'decrypt.html',
        filename=secure_file.filename
    )

# ==========================================
# LOGS
# ==========================================
@app.route('/logs')
@login_required
def logs():

    if current_user.role != 'admin':

        abort(403)

    logs = AuditLog.query.order_by(
        AuditLog.timestamp.desc()
    ).all()

    return render_template(
        'logs.html',
        logs=logs
    )

# ==========================================
# ADMIN PANEL
# ==========================================
@app.route('/admin')
@login_required
def admin_panel():

    if current_user.role != 'admin':

        abort(403)

    users = User.query.all()

    files = SecureFile.query.all()

    logs = AuditLog.query.order_by(
        AuditLog.timestamp.desc()
    ).limit(10).all()

    total_users = User.query.count()

    total_files = SecureFile.query.count()

    total_logs = AuditLog.query.count()

    return render_template(
        'admin.html',
        users=users,
        files=files,
        logs=logs,
        total_users=total_users,
        total_files=total_files,
        total_logs=total_logs
    )

# ==========================================
# DELETE USER
# ==========================================
@app.route('/admin/delete-user/<int:user_id>')
@login_required
def admin_delete_user(user_id):

    if current_user.role != 'admin':

        abort(403)

    user = User.query.get_or_404(user_id)

    if user.id == current_user.id:

        flash('You cannot delete yourself')

        return redirect('/admin')

    user_files = SecureFile.query.filter_by(
        user_id=user.id
    ).all()

    for file in user_files:

        path = os.path.join(
            'encrypted_files',
            file.stored_filename
        )

        if os.path.exists(path):

            os.remove(path)

        db.session.delete(file)

    log = AuditLog(
        action='ADMIN_DELETE_USER',
        username=current_user.username,
        filename=user.username
    )

    db.session.add(log)

    db.session.delete(user)

    db.session.commit()

    flash('User deleted successfully')

    return redirect('/admin')

# ==========================================
# MAIN
# ==========================================
if __name__ == '__main__':

    # CREATE REQUIRED DIRECTORIES

    os.makedirs(
        'encrypted_files',
        exist_ok=True
    )

    os.makedirs(
        'decrypted_files',
        exist_ok=True
    )

    # CREATE DATABASE TABLES

    with app.app_context():

        db.create_all()

    # SERVER INFORMATION

    print("\n========================================")
    print("   SECURE STORAGE PLATFORM STARTED")
    print("========================================\n")

    print("LOCAL ACCESS:")
    print("http://127.0.0.1:5000\n")

    print("NETWORK ACCESS:")
    print("http://192.168.100.205:5000\n")

    print("FEATURES ENABLED:")
    print("✔ AES-256 File Encryption")
    print("✔ SHA256 Integrity Verification")
    print("✔ Role-Based Access Control")
    print("✔ Audit Logging")
    print("✔ Admin Security Dashboard")
    print("✔ Multi-Device Network Access\n")

    print("INSTRUCTIONS:")
    print("- Connect phone to SAME WiFi")
    print("- Open NETWORK ACCESS URL on phone")
    print("- Press CTRL+C to stop server\n")

    print("========================================\n")

    # RUN SERVER

    app.run(

        host='0.0.0.0',

        port=5000,

        debug=True,

        threaded=True

    )
