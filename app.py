# Importing key Libraries

import os
from flask import Flask, flash, redirect, render_template, request, session, url_for, send_file
from functools import wraps
from flask_session import Session
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timezone, timedelta
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
import re
import psycopg
import requests
from email_validator import validate_email, EmailNotValidError
import urllib.parse
from werkzeug.middleware.proxy_fix import ProxyFix   

# Configure application
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
auth = OAuth(app)
load_dotenv()

auth.register(
    name='google',
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={
        'scope': 'openid email profile'
    }
)

app.secret_key = os.getenv("SECRET_KEY")

session_db = SQLAlchemy()

# Configure session to use sqlalchemy
app.config["SESSION_PERMANENT"] = False
app.config['SESSION_COOKIE_SECURE'] = True  # Keep True for HTTPS
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CRITICAL: Must be 'Lax' for OAuth redirects
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config["SESSION_TYPE"] = "sqlalchemy"
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL")
app.config["SESSION_SQLALCHEMY"] = session_db
session_db.init_app(app)
Session(app)

with app.app_context():
    session_db.create_all()

# Ensure responses aren't cached
@app.after_request
def after_request(response):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Expires"] = 0
    response.headers["Pragma"] = "no-cache"
    return response

# Decorate routes to require login.
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect("/login/callback")
        return f(*args, **kwargs)
    return decorated_function

# Adds context (who is the user?) to each page
@app.context_processor
def inject_user():
    return dict(user=session.get('user'))

# This is the Homepage
@app.route("/")
@login_required
def index():
    return render_template("index.html")


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        # If you have form logic, handle it here
        # For Google OAuth, we usually just redirect on GET
        pass
    
    # Construct the redirect URI for Google to send the user back to
    redirect_uri = url_for('login_callback', _external=True, _scheme='https')
    
    # Trigger the Google OAuth redirect
    return auth.google.authorize_redirect(redirect_uri)

@app.route('/login/callback') # Ensure this matches your Google Console Redirect URI
def login_callback():
    
    print(f"Session before token exchange: {dict(session)}")

    try:
        # 1. Exchange code for token (Authlib automatically parses ID token here)
        token = auth.google.authorize_access_token()
        
        # 2. Extract user info from the automatically parsed 'userinfo' key
        user_info = token.get('userinfo')
        
        if not user_info:
            flash("Failed to retrieve user information.", "danger")
            return redirect("/login")

        post_email = user_info.get("email")
        post_name = user_info.get("name")

        # 3. PostgreSQL Integration (Missing in your snippet)
        conn = psycopg.connect(os.getenv("DATABASE_URL"))
        cur = conn.cursor()
        
        # Check if user exists
        cur.execute("SELECT id FROM users WHERE email = %s", (post_email,))
        user = cur.fetchone()
        
        user_id = None # Initialize variable

        if not user:
            # Create new user
            cur.execute(
                "INSERT INTO users (email, name, created_at) VALUES (%s, %s, NOW()) RETURNING id",
                (post_email, post_name)
            )
            # FIX: Capture the returned ID here
            new_user_record = cur.fetchone()
            user_id = new_user_record[0] 
            conn.commit()
        else:
            # FIX: Use the existing ID
            user_id = user[0]
        
        cur.close()
        conn.close()

        # 4. Set Session
        session['user'] = {
            'email': post_email,
            'name': post_name,
            'id': user_id  # Now this is always valid
        }

    except Exception as e:
        # Handle authorization errors gracefully
        flash(f"Login failed: {str(e)}", "danger")
        return redirect("/login")
    
# Logout process
@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect('/')
