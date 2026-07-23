# Importing key Libraries

import os
from flask import Flask, flash, redirect, render_template, request, url_for, send_file, abort, session
from functools import wraps
from flask_mail import Mail
from flask_session import Session
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename
from flask_security import (Security, SQLAlchemyUserDatastore, hash_password, 
                        auth_required, login_required, roles_required, 
                        current_user, login_user, logout_user, user_registered)   
from flask_security.models import fsqla_v3 as fsqla
from flask_security.utils import verify_and_update_password
from flask_mail import Mail
from config import Config
from sqlalchemy import func

RECORDS_DIR = "/home/server/webapp/private_files/records"

# Configure application
app = Flask(__name__)
app.config.from_object(Config)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
load_dotenv()

app.secret_key = os.getenv("SECRET_KEY")

session_db = SQLAlchemy()

app.config["SESSION_SQLALCHEMY"] = session_db

session_db.init_app(app)
mail = Mail(app)
Session(app)

# Flask-Security setup

# Set up the model mixins with the db instance
fsqla.FsModels.set_db_info(session_db)

class Role(session_db.Model, fsqla.FsRoleMixin):
    pass

class User(session_db.Model, fsqla.FsUserMixin):
    roles = session_db.relationship('Role', secondary='roles_users', backref='users')

class DownloadLog(session_db.Model):
    id = session_db.Column(session_db.Integer, primary_key=True)
    user_id = session_db.Column(session_db.Integer, session_db.ForeignKey('user.id'))
    user_email_snapshot = session_db.Column(session_db.String(255))
    filename = session_db.Column(session_db.String(255), nullable=False)
    downloaded_at = session_db.Column(session_db.DateTime(timezone=True),
                                       default=lambda: datetime.now(timezone.utc))
    ip_address = session_db.Column(session_db.String(45))  # supports IPv6

    user = session_db.relationship('User', backref='downloads')

user_datastore = SQLAlchemyUserDatastore(session_db, User, Role)
security = Security(app, user_datastore)

with app.app_context():
    session_db.create_all()

    admin_role = user_datastore.find_or_create_role(name='admin', description='Site Administrator')
    

# Ensure responses aren't cached
@app.after_request
def after_request(response):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Expires"] = 0
    response.headers["Pragma"] = "no-cache"
    return response

@app.context_processor
def inject_user():
    return dict(user=current_user if current_user.is_authenticated else None)   


# This is the Homepage
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/check-email")
def check_email():
    return render_template("check-email.html")

@app.route("/college-projects")
def college():
    return render_template("college-projects.html")

@app.route("/academic-records")
@auth_required('token', 'session')
def academy():
    return render_template("academic-records.html")

@app.route("/academic-records/download/<path:filename>")
@auth_required('token', 'session')
def download_record(filename):
    safe_name = secure_filename(filename)
    file_path = os.path.join(RECORDS_DIR, safe_name)

    # Prevent path traversal even after secure_filename
    if not os.path.abspath(file_path).startswith(os.path.abspath(RECORDS_DIR)):
        abort(403)

    if not os.path.isfile(file_path):
        abort(404)

    log_entry = DownloadLog(
        user_id=current_user.id,
        user_email_snapshot=current_user.email,
        filename=safe_name,
        ip_address=request.remote_addr
    )
    session_db.session.add(log_entry)
    session_db.session.commit()

    return send_file(file_path, as_attachment=True, download_name=safe_name)

@app.route("/admin-dashboard", methods=["GET", "POST"])
@auth_required('token', 'session')
@roles_required('admin')
def admin_dashboard():
    if request.method == "POST":
        user_id = request.form.get("user_id")
        target_user = User.query.get_or_404(user_id)

        # Prevent an admin from removing their own admin role or disabling themselves
        selected_roles = request.form.getlist("roles")
        if target_user.id == current_user.id and "admin" not in selected_roles:
            flash("You can't remove your own admin role.", "danger")
            return redirect(url_for("admin_dashboard"))
        if target_user.id == current_user.id and "active" not in request.form:
            flash("You can't deactivate your own account.", "danger")
            return redirect(url_for("admin_dashboard"))

        # Update roles
        all_roles = Role.query.all()
        target_user.roles = [r for r in all_roles if r.name in selected_roles]

        # Update active status
        target_user.active = "active" in request.form

        session_db.session.commit()
        flash(f"Updated {target_user.email}.", "success")
        return redirect(url_for("admin_dashboard"))

    users = User.query.order_by(User.email).all()
    all_roles = Role.query.all()
    return render_template("admin-dashboard.html", users=users, all_roles=all_roles)

@app.route("/admin-dashboard/delete/<int:user_id>", methods=["POST"])
@auth_required('token', 'session')
@roles_required('admin')
def delete_user(user_id):
    target_user = User.query.get_or_404(user_id)

    if target_user.id == current_user.id:
        flash("You can't delete your own account.", "danger")
        return redirect(url_for("admin_dashboard"))

    email = target_user.email
    user_datastore.delete_user(target_user)
    session_db.session.commit()
    flash(f"Deleted {email}.", "success")
    return redirect(url_for("admin_dashboard"))

@user_registered.connect_via(app)
def user_registered_sighandler(sender, user, **extra):
    # Ensure the 'user' role exists
    default_role = user_datastore.find_or_create_role(name='user')
    # Assign it to the new user
    user_datastore.add_role_to_user(user, default_role)
    session_db.session.commit()

@app.route("/admin-dashboard/downloads")
@auth_required('token', 'session')
@roles_required('admin')
def download_logs():
    # Per-file counts
    file_counts = (
        session_db.session.query(
            DownloadLog.filename,
            func.count(DownloadLog.id).label('count')
        )
        .group_by(DownloadLog.filename)
        .order_by(func.count(DownloadLog.id).desc())
        .all()
    )

    # Full log, most recent first
    page = request.args.get('page', 1, type=int)
    logs = DownloadLog.query.order_by(DownloadLog.downloaded_at.desc()).paginate(page=page, per_page=50)

    return render_template("admin-downloads.html", file_counts=file_counts, logs=logs)
    
# Logout process
@app.route('/logout')
def logout():
    logout_user()
    return redirect('/')
