# Importing key Libraries

import os
from flask import Flask, flash, redirect, render_template, request, session, url_for, send_file
from functools import wraps
from flask_session import Session
from datetime import datetime, timezone, timedelta
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
import re
from google.oauth2.credentials import Credentials
from email_validator import validate_email, EmailNotValidError
import base64
from email.mime.text import MIMEText
import pytz
import urllib.parse

# Configure application
app = Flask(__name__)
load_dotenv()
app.secret_key = os.getenv("SECRET_KEY")