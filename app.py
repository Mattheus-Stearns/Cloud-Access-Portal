# Importing key Libraries

import os
from flask import Flask, flash, redirect, render_template, request, session, url_for, send_file
from functools import wraps
from flask_session import Session
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
import re
import psycopg
import requests
from email_validator import validate_email, EmailNotValidError
import urllib.parse
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_security import (Security, SQLAlchemyUserDatastore, hash_password, 
                        auth_required, login_required, roles_required, 
                        current_user, login_user, logout_user, user_registered)   
from flask_security.models import fsqla_v3 as fsqla
from flask_security.utils import verify_and_update_password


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

app.config['SECURITY_PASSWORD_SALT'] = os.getenv("SECURITY_PASSWORD_SALT")
app.config['SECURITY_REGISTERABLE'] = True
app.config['SECURITY_LOGIN_USER_TEMPLATE'] = 'security/login_user.html'
app.config['SECURITY_REGISTER_USER_TEMPLATE'] = 'security/register_user.html'

session_db.init_app(app)
Session(app)

# Flask-Security setup

# Set up the model mixins with the db instance
fsqla.FsModels.set_db_info(session_db)

class Role(session_db.Model, fsqla.FsRoleMixin):
    pass

class User(session_db.Model, fsqla.FsUserMixin):
    pass

# Create the many-to-many relationship table
roles_users = session_db.Table('roles_users',
    session_db.Column('user_id', session_db.Integer(), session_db.ForeignKey('user.id')),
    session_db.Column('role_id', session_db.Integer(), session_db.ForeignKey('role.id'))
)

# Link the relationship to the User model if not using the mixin's default
# (The mixin usually handles this, but explicit definition ensures clarity in custom setups)
User.roles = session_db.relationship('Role', secondary=roles_users, backref=session_db.backref('users', lazy='dynamic'))

user_datastore = SQLAlchemyUserDatastore(session_db, User, Role)
security = Security(app, user_datastore)

with app.app_context():
    session_db.create_all()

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
@auth_required()
def index():
    return render_template("index.html")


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
