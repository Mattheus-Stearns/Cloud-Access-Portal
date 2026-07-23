# Importing key Libraries

import os
from flask import Flask, flash, redirect, render_template, request, session, url_for, send_file
from functools import wraps
from flask_mail import Mail
from flask_session import Session
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
import re
import psycopg
import requests
from email_validator import validate_email, EmailNotValidError
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_security import (Security, SQLAlchemyUserDatastore, hash_password, 
                        auth_required, login_required, roles_required, 
                        current_user, login_user, logout_user, user_registered)   
from flask_security.models import fsqla_v3 as fsqla
from flask_security.utils import verify_and_update_password
from flask_mail import Mail


# Configure application
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
load_dotenv()

app.secret_key = os.getenv("SECRET_KEY")

session_db = SQLAlchemy()

# Configure session to use sqlalchemy
app.config["SESSION_PERMANENT"] = False
app.config['SESSION_COOKIE_SECURE'] = True  # Keep True for HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config["SESSION_TYPE"] = "sqlalchemy"
app.config["SESSION_SQLALCHEMY"] = session_db

app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL")
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {"pool_pre_ping": True}

app.config['MAIL_SERVER'] = os.getenv("MAIL_SERVER")
app.config['MAIL_PORT'] = int(os.getenv("MAIL_PORT", 587))
app.config['MAIL_USE_TLS'] = os.getenv("MAIL_USE_TLS", "True") == "True"
app.config['MAIL_USERNAME'] = os.getenv("MAIL_USERNAME")
app.config['MAIL_PASSWORD'] = os.getenv("MAIL_PASSWORD")
app.config['MAIL_DEFAULT_SENDER'] = os.getenv("MAIL_DEFAULT_SENDER")

app.config['SECURITY_CONFIRMABLE'] = True
app.config['SECURITY_SEND_REGISTER_EMAIL'] = True
app.config['SECURITY_EMAIL_SENDER'] = os.getenv("MAIL_DEFAULT_SENDER")

app.config['SECURITY_PASSWORD_SALT'] = os.getenv("SECURITY_PASSWORD_SALT")
app.config['SECURITY_REGISTERABLE'] = True
app.config['SECURITY_LOGIN_USER_TEMPLATE'] = 'security/login_user.html'
app.config['SECURITY_REGISTER_USER_TEMPLATE'] = 'security/register_user.html'
app.config['SECURITY_POST_REGISTER_VIEW'] = '/check-email'
app.config['SECURITY_POST_CONFIRM_VIEW'] = '/login'
app.config['SECURITY_CHANGE_EMAIL'] = True
app.config['SECURITY_POST_CHANGE_EMAIL_VIEW'] = '/'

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

    
# Logout process
@app.route('/logout')
def logout():
    logout_user()
    return redirect('/')
