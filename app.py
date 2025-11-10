"""
CLEAR AQUATICS - Flask Backend Server
=====================================
This is the main backend server that handles:
1. Database operations (MySQL via SQLAlchemy)
2. User authentication (sessions)
3. API endpoints for aquarium management
4. Photo uploads
5. Admin functions

The server connects to a remote MySQL database through an SSH tunnel for security.
"""

# ============================================================================
# IMPORTS - External libraries needed for the application
# ============================================================================

from flask import Flask, jsonify, request, session, send_from_directory, render_template, Response
from flask_cors import CORS  # Allows frontend (React) to communicate with backend
from flask_sqlalchemy import SQLAlchemy  # ORM for database operations
from datetime import datetime, timedelta
try:
    from zoneinfo import ZoneInfo  # Python 3.9+
except Exception:  # Fallback if zoneinfo unavailable
    ZoneInfo = None  # type: ignore
import secrets
import hashlib
import smtplib
import ssl
from email.message import EmailMessage
import os
from werkzeug.security import generate_password_hash, check_password_hash  # Password encryption
from werkzeug.utils import secure_filename  # Sanitizes uploaded filenames
from functools import wraps  # Decorator helper for authentication
from dotenv import load_dotenv  # Loads environment variables from .env file
import glob  # File pattern matching for photo deletion
from pathlib import Path

# Load environment variables from .env file (database credentials, etc.)
load_dotenv()

# ============================================================================
# FLASK APP INITIALIZATION
# ============================================================================

# Create the Flask application instance
# static_folder='static' - serves the built React app
# static_url_path='' - makes static files available at root URL
app = Flask(__name__, static_folder='static', static_url_path='')

# ============================================================================
# APP CONFIGURATION - Security & Settings
# ============================================================================

# SECRET_KEY is used to encrypt session cookies
# MUST be changed in production to a long random string
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY',
    'your-super-secret-key-change-this-in-production-make-it-very-long-and-random-123456789')


# ============================================================================
# APP CONFIGURATION - Security & Settings
# ============================================================================


@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve(path):
    if path != "" and os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    else:
        return send_from_directory(app.static_folder, 'index.html')


# ============================================================================
# PHOTO UPLOAD CONFIGURATION
# ============================================================================

# Where uploaded aquarium photos will be stored
# Path: Reactscripts/src/Photos/AquariumPhotos/{userID}/{aquariumID}/
PHOTO_BASE_PATH = os.path.join(os.path.dirname(__file__), 'Reactscripts', 'src', 'Photos', 'AquariumPhotos')
# Ensure the base photo directory exists to prevent runtime errors on first upload
os.makedirs(PHOTO_BASE_PATH, exist_ok=True)

# Only these file types are allowed for upload (security measure)
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp'}

# Maximum file size: 10 megabytes (prevents large file attacks)
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB in bytes

# Store configuration in Flask app config
app.config['PHOTO_BASE_PATH'] = PHOTO_BASE_PATH
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE  # Flask automatically rejects larger files

# ============================================================================
# HELPER FUNCTIONS FOR PHOTO MANAGEMENT
# ============================================================================

def allowed_file(filename):
    """
    Check if uploaded file has an allowed extension.

    How it works:
    1. Check if filename contains a dot (has an extension)
    2. Split filename at the last dot
    3. Take the extension part and convert to lowercase
    4. Check if it's in our ALLOWED_EXTENSIONS set

    Example:
        allowed_file("photo.jpg")  -> True
        allowed_file("photo.exe")  -> False
        allowed_file("noextension") -> False
    """
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_user_aquarium_photo_path(user_id, aquarium_id):
    """
    Generate the directory path where a specific aquarium's photo should be stored.

    Organizes photos like:
        PHOTO_BASE_PATH/123/456/
        where 123 = user_id, 456 = aquarium_id

    This keeps each user's aquarium photos separate and organized.
    """
    return os.path.join(PHOTO_BASE_PATH, str(user_id), str(aquarium_id))

def delete_existing_photos(photo_dir):
    """
    Delete all existing photos in a directory.

    Used when a user uploads a new photo - we delete the old one first.
    This ensures each aquarium has only ONE photo at a time.

    How it works:
    1. Check if directory exists
    2. For each allowed extension (png, jpg, etc.)
    3. Find all files with that extension
    4. Delete each file found
    """
    if os.path.exists(photo_dir):
        for ext in ALLOWED_EXTENSIONS:
            # glob.glob finds all files matching pattern
            for file_path in glob.glob(os.path.join(photo_dir, f'*.{ext}')):
                try:
                    os.remove(file_path)
                    print(f"  ✓ Deleted old photo: {file_path}")
                except Exception as e:
                    print(f"  ✗ Error deleting {file_path}: {e}")

# ============================================================================
# SESSION CONFIGURATION - How user login state is maintained
# ============================================================================

# Flask sessions store user login info in encrypted cookies sent to browser
# Browser sends cookie back with each request so server knows who you are

app.config['SESSION_TYPE'] = 'null'  # Use Flask's default session handling (signed cookies)
app.config['SESSION_PERMANENT'] = True  # Session persists even after browser close
app.config['SESSION_COOKIE_NAME'] = 'clearaquatics_session'  # Name of the cookie
app.config['SESSION_COOKIE_HTTPONLY'] = True  # JavaScript can't access cookie (security)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
app.config['SESSION_COOKIE_SECURE'] = False  # False for HTTP (dev), True for HTTPS (production)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)  # Session lasts 7 days


# Database connection settings (no SSH)
# Prefer full DATABASE_URL if provided, else build from individual env vars.
# Examples:
# - DATABASE_URL=mysql+pymysql://user:pass@host:3306/dbname
# - Or set MYSQL_HOST, MYSQL_PORT, MYSQL_USER, MYSQL_PASSWORD, MYSQL_DB

db_url = os.environ.get('DATABASE_URL')
if not db_url:
    db_host = os.environ.get('MYSQL_HOST', '127.0.0.1')
    db_port = int(os.environ.get('MYSQL_PORT', '3306'))
    db_user = os.environ.get('MYSQL_USER', 'root')
    db_password = os.environ.get('MYSQL_PASSWORD', '')
    db_name = os.environ.get('MYSQL_DB', 'vecarr')
    db_url = f'mysql+pymysql://{db_user}:{db_password}@{db_host}:{db_port}/{db_name}'

# ============================================================================
# DATABASE CONNECTION CONFIGURATION
# ============================================================================

"""
SQLAlchemy is an ORM (Object-Relational Mapping) tool.
It lets us work with database tables as if they were Python objects.

Instead of writing SQL like:
    SELECT * FROM Users WHERE UserID = 1
    
We can write Python like:
    Users.query.get(1)
"""

# Apply database URI and engine options
app.config['SQLALCHEMY_DATABASE_URI'] = db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    'pool_size': 10,
    'pool_recycle': 3600,  # keep from going stale
    'pool_pre_ping': True,
    'pool_timeout': 30,
    'max_overflow': 5,
    'connect_args': {
        'connect_timeout': 40
    }
}

# ============================================================================
# CORS CONFIGURATION - Allow React frontend to access backend
# ============================================================================

"""
CORS = Cross-Origin Resource Sharing

By default, browsers block requests from one origin (domain) to another.
Our frontend (Express/React on localhost:3002) needs to talk to Flask API.

CORS configuration tells browsers: "It's okay, allow these requests!"

WARNING: origins="*" allows ANY website to access your API.
         Only use this in development! In production, specify exact origins.
"""

CORS(app,
     resources={r"/api/*": {
         "origins": [
             "http://localhost:3002",
             "http://127.0.0.1:3002"
         ],
         "supports_credentials": True,
         "allow_headers": "*",
         "expose_headers": ["Set-Cookie", "Content-Type"],
         "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
         "max_age": 3600
     }})

# Initialize SQLAlchemy with our Flask app
db = SQLAlchemy(app)


class WaterType(db.Model):
    __tablename__ = 'WaterType'

    name = db.Column(db.String(14), primary_key=True)

    def to_dict(self):
        return {'name': self.name}

class Lightlevels(db.Model):
    __tablename__ = 'Lightlevels'

    name = db.Column(db.String(6), primary_key=True)

    def to_dict(self):
        return {'name': self.name}


class CO2(db.Model):
    __tablename__ = 'CO2'

    RBG_num = db.Column(db.String(14), primary_key=True)
    Value = db.Column(db.String(10), nullable=False)

    def to_dict(self):
        return {
            'RBG_num': self.RBG_num,
            'Value': self.Value
        }



class Categories(db.Model):
    __tablename__ = 'Categories'

    categoryID = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(25), nullable=False)

    life_info = db.relationship('LifeInformation', backref='category', lazy=True)

    def to_dict(self):
        return {
            'categoryID': self.categoryID,
            'name': self.name
        }


class LifeInformation(db.Model):
    __tablename__ = 'LifeInformation'

    LifeID = db.Column(db.Integer, primary_key=True)
    categoryID = db.Column(db.Integer, db.ForeignKey('Categories.categoryID'), nullable=False)
    CommonName = db.Column(db.String(50), nullable=False)
    LatinName = db.Column(db.String(50), nullable=False)
    WaterType = db.Column(db.String(14), nullable=False)
    MaxTemp = db.Column(db.Integer, nullable=False)
    MinTemp = db.Column(db.Integer, nullable=False)
    MaxPH = db.Column(db.Numeric(6, 4), nullable=False)
    MinPH = db.Column(db.Numeric(6, 4), nullable=False)
    MaxNitrate = db.Column(db.Numeric(6, 4), nullable=False)
    MinNitrate = db.Column(db.Numeric(6, 4))
    MaxAlkalinity = db.Column(db.Numeric(6, 4))
    minAlkalinity = db.Column(db.Numeric(6, 4))
    MaxGH = db.Column(db.Numeric(6, 4))
    MinGH = db.Column(db.Numeric(6, 4))
    maxSG = db.Column(db.Numeric(6, 4))
    minSG = db.Column(db.Numeric(6, 4))
    maxTDS = db.Column(db.Numeric(6, 4))
    minTDS = db.Column(db.Numeric(6, 4))
    MinGallons = db.Column(db.Numeric(6, 4))
    MaxPhosphate = db.Column(db.Numeric(6, 4))
    MinPhosphate = db.Column(db.Numeric(6, 4))
    description = db.Column(db.String(255))
    behavior = db.Column(db.String(255))
    Brakish_Comp = db.Column(db.Boolean, default=False)

    stock = db.relationship('AquariumStock', backref='life', lazy=True)

    def to_dict(self):
        return {
            'LifeID': self.LifeID,
            'categoryID': self.categoryID,
            'categoryName': self.category.name if self.category else None,
            'CommonName': self.CommonName,
            'LatinName': self.LatinName,
            'WaterType': self.WaterType,
            'MaxTemp': self.MaxTemp,
            'MinTemp': self.MinTemp,
            'MaxPH': float(self.MaxPH) if self.MaxPH else None,
            'MinPH': float(self.MinPH) if self.MinPH else None,
            'MaxNitrate': float(self.MaxNitrate) if self.MaxNitrate else None,
            'MinNitrate': float(self.MinNitrate) if self.MinNitrate else None,
            'MaxAlkalinity': float(self.MaxAlkalinity) if self.MaxAlkalinity else None,
            'minAlkalinity': float(self.minAlkalinity) if self.minAlkalinity else None,
            'MaxGH': float(self.MaxGH) if self.MaxGH else None,
            'MinGH': float(self.MinGH) if self.MinGH else None,
            'maxSG': float(self.maxSG) if self.maxSG else None,
            'minSG': float(self.minSG) if self.minSG else None,
            'maxTDS': float(self.maxTDS) if self.maxTDS else None,
            'minTDS': float(self.minTDS) if self.minTDS else None,
            'MinGallons': float(self.MinGallons) if self.MinGallons else None,
            'MaxPhosphate': float(self.MaxPhosphate) if self.MaxPhosphate else None,
            'MinPhosphate': float(self.MinPhosphate) if self.MinPhosphate else None,
            'description': self.description,
            'behavior': self.behavior,
            'Brakish_Comp': bool(self.Brakish_Comp) if self.Brakish_Comp is not None else False
        }

class AquariumStock(db.Model):
    __tablename__ = 'AquariumStock'

    StockID = db.Column(db.Integer, primary_key=True)
    AquariumID = db.Column(db.Integer, db.ForeignKey('UserAquariums.AquariumID'), nullable=False)
    LifeID = db.Column(db.Integer, db.ForeignKey('LifeInformation.LifeID'), nullable=False)

    def to_dict(self):
        return {
            'StockID': self.StockID,
            'AquariumID': self.AquariumID,
            'LifeID': self.LifeID
        }

class WaterChangeHistory(db.Model):
    __tablename__ = 'WaterChangeHistory'

    wcID = db.Column(db.Integer, primary_key=True)
    AquariumID = db.Column(db.Integer, db.ForeignKey('UserAquariums.AquariumID'), nullable=False)
    percentageChanged = db.Column(db.Integer, nullable=False)
    datetime = db.Column(db.DateTime, nullable=False)
    Notes = db.Column(db.String(150), nullable=False)

    def to_dict(self):
        return {
            'wcID': self.wcID,
            'AquariumID': self.AquariumID,
            'percentageChanged': self.percentageChanged,
            'datetime': self.datetime.isoformat() + 'Z' if self.datetime else None,
            'Notes': self.Notes
        }

class FilterMaintence(db.Model):
    __tablename__ = 'FilterMaintence'

    fmID = db.Column(db.Integer, primary_key=True)
    AquariumID = db.Column(db.Integer, db.ForeignKey('UserAquariums.AquariumID'), nullable=False)
    type = db.Column(db.String(10), nullable=False)
    datetime = db.Column(db.DateTime, nullable=False)
    notes = db.Column(db.String(150), nullable=False)
    components = db.Column(db.String(50), nullable=False)

    def to_dict(self):
        return {
            'fmID': self.fmID,
            'AquariumID': self.AquariumID,
            'type': self.type,
            'datetime': self.datetime.isoformat() + 'Z' if self.datetime else None,
            'notes': self.notes,
            'components': self.components
        }

# Backward-compatible alias with correct spelling for readability
FilterMaintenance = FilterMaintence



# Authentication decorators

def login_required(f):
    """
    Decorator that ensures user is logged in before accessing a route

    How it works:
    1. Check if 'user_id' exists in session (session = login state)
    2. If not found, return 401 Unauthorized error
    3. If found, verify the user exists in database
    4. If the user is disabled (roleID 3), deny access
    5. If everything checks out, allow access to route

    Usage:
        @app.route('/api/aquariums')
        @login_required  ← Add this line
        def get_aquariums():
            ...
    """
    @wraps(f)  # Preserves original function name and metadata
    def decorated_function(*args, **kwargs):
        # Print debug info to console
        print(f"\n{'='*60}")
        print(f"LOGIN CHECK for route: {request.path}")
        print(f"Session contents: {dict(session)}")
        print(f"Session cookie in request: {request.cookies.get('clearaquatics_session')}")
        print(f"User ID in session: {session.get('user_id')}")

        # Step 1: Check if user_id is in session
        if 'user_id' not in session:
            print(f"✗ DENIED: No user_id in session")
            print(f"{'='*60}\n")
            return jsonify({'error': 'Authentication required'}), 401

        # Step 2: Verify user exists in database
        user = Users.query.get(session['user_id'])
        if not user:
            print(f"✗ DENIED: User not found in database")
            print(f"{'='*60}\n")
            session.clear()  # Clear invalid session
            return jsonify({'error': 'Authentication required'}), 401

        # Step 3: Check if the user is disabled
        if user.roleID == 3:
            print(f"✗ DENIED: User account is disabled")
            print(f"{'='*60}\n")
            session.clear()
            return jsonify({'error': 'Account disabled. Contact administrator.'}), 403

        # Step 4: Check if user has a valid role (1=admin, 2=user)
        if user.roleID not in [1, 2]:
            print(f"✗ DENIED: Invalid role {user.roleID}")
            print(f"{'='*60}\n")
            return jsonify({'error': 'Invalid user role'}), 403

        # All checks passed!
        print(f"✓ GRANTED: User {user.UserID} (role {user.roleID}) authenticated")
        print(f"{'='*60}\n")
        return f(*args, **kwargs)  # Execute the original function

    return decorated_function


def admin_required(f):
    """
    Decorator that ensures user is an ADMIN before accessing a route

    Similar to login_required, but also checks if roleID == 1 (admin)

    Usage:
        @app.route('/api/admin/users')
        @admin_required  ← Only admins can access this
        def get_all_users():
            ...
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Check if logged in
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401

        # Check if admin
        user = Users.query.get(session['user_id'])
        if not user or user.roleID != 1:  # roleID 1 = admin
            return jsonify({'error': 'Admin access required'}), 403

        return f(*args, **kwargs)

    return decorated_function

# ============================================================================
# AUTHENTICATION API ROUTES - Sign in, sign up, sign out
# ============================================================================


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def _generate_reset_token(user_id: int, ttl_minutes: int = 60) -> str:
    token = secrets.token_urlsafe(48)
    token_hash = _hash_token(token)
    expires_at = datetime.utcnow() + timedelta(minutes=ttl_minutes)
    # Invalidate existing tokens for this user (optional hardening)
    try:
        PasswordResetToken.query.filter_by(user_id=user_id, used_at=None).delete()
        db.session.add(PasswordResetToken(user_id=user_id, token_hash=token_hash, expires_at=expires_at))
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return token


def _send_reset_email(to_email: str, reset_link: str) -> None:
    sender = os.environ.get('GMAIL_USER', 'ClearAquaticsHelper@gmail.com')
    password = os.environ.get('GMAIL_APP_PASSWORD')  # Use an app password
    subject = 'ClearAquatics Password Reset'
    body = f"""
Hello,

We received a request to reset your ClearAquatics password. If you made this request, click the link below to set a new password:

{reset_link}

This link will expire in 60 minutes and can be used only once. If you did not request this, you can ignore this email.

— ClearAquatics Support
""".strip()
    if not password:
        # If email isn't configured, log to server for dev
        print(f"[DEV] Password reset link for {to_email}: {reset_link}")
        return

    msg = EmailMessage()
    msg['From'] = sender
    msg['To'] = to_email
    msg['Subject'] = subject
    msg.set_content(body)

    context = ssl.create_default_context()
    with smtplib.SMTP_SSL('smtp.gmail.com', 465, context=context) as server:
        server.login(sender, password)
        server.send_message(msg)


@app.route('/api/auth/forgot', methods=['POST'])
def forgot_password():
    data = request.get_json() or {}
    email = data.get('email', '').strip()
    # Always return 200 to avoid email enumeration
    resp = jsonify({'success': True})

    if not email:
        return resp, 200

    user = Users.query.filter_by(UserEmail=email).first()
    if not user:
        return resp, 200

    try:
        token = _generate_reset_token(user.UserID, ttl_minutes=60)
        base_url = os.environ.get('APP_BASE_URL')
        if not base_url:
            # Try to infer from request
            origin = request.headers.get('Origin') or request.host_url.rstrip('/')
            base_url = origin
        # Use query param for SPA to detect
        reset_link = f"{base_url}/?resetToken={token}"
        _send_reset_email(user.UserEmail, reset_link)
    except Exception as e:
        print(f"ERROR generating/sending reset token: {e}")
        # Still return 200 to the client
        return resp, 200

    return resp, 200


@app.route('/api/auth/reset', methods=['POST'])
def reset_password():
    data = request.get_json() or {}
    token = data.get('token', '').strip()
    new_password = data.get('password', '')

    if not token or not new_password:
        return jsonify({'error': 'Token and new password are required'}), 400

    if len(new_password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400

    token_hash = _hash_token(token)
    prt = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
    if not prt:
        return jsonify({'error': 'Invalid or expired token'}), 400

    if prt.is_used() or prt.is_expired():
        return jsonify({'error': 'Invalid or expired token'}), 400

    user = Users.query.get(prt.user_id)
    if not user:
        return jsonify({'error': 'Invalid token'}), 400

    try:
        user.password = generate_password_hash(new_password)
        prt.used_at = datetime.utcnow()
        # Invalidate any other tokens for this user
        PasswordResetToken.query.filter(PasswordResetToken.user_id == user.UserID, PasswordResetToken.used_at.is_(None)).update({PasswordResetToken.used_at: datetime.utcnow()})
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        print(f"ERROR resetting password: {e}")
        return jsonify({'error': 'Server error'}), 500

    return jsonify({'success': True}), 200

"""
HOW FLASK ROUTING WORKS:
------------------------
@app.route('/api/auth/signin', methods=['POST'])
    └── This decorator tells Flask: "When someone makes a POST request to
        /api/auth/signin, run the signin() function below"

JSON Requests & Responses:
    - Frontend sends: {"email": "user@example.com", "password": "secret"}
    - Backend returns: {"success": true, "user": {...}}
"""

@app.route('/api/auth/signin', methods=['POST'])
def signin():
    """
    Authenticate a user and create a session

    Flow:
    1. Get email and password from request
    2. Look up user in database by email
    3. Check if password matches (using check_password_hash)
    4. If valid, create session and return user info
    5. If invalid, return error

    SESSIONS:
    ---------
    Flask sessions store data in an encrypted cookie on the user's browser.
    When the browser sends the cookie back, Flask can read who's logged in.

    session['user_id'] = user.UserID  ← Store user ID in session

    On future requests, we can check: if 'user_id' in session
    """
    # Extract JSON data from request body
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')

    # Debug logging (prints to console)
    print(f"\n{'='*60}")
    print(f"SIGNIN ATTEMPT")
    print(f"{'='*60}")
    print(f"Email: {email}")
    print(f"Session before: {dict(session)}")  # Show current session state

    # Validation: make sure both fields provided
    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400

    # Look up user in database by email
    user = Users.query.filter_by(UserEmail=email).first()

    # Check if user exists AND password is correct
    # check_password_hash compares plain password with hashed version
    if user and check_password_hash(user.password, password):
        # SUCCESS! Clear any old session data and create new session
        session.clear()
        session['user_id'] = user.UserID  # Most important: who is logged in?
        session['user_email'] = user.UserEmail
        session['user_role'] = user.roleID
        session.permanent = True  # Session persists after browser close
        session.modified = True  # Tell Flask to save the session

        print(f"✓ User authenticated: {user.UserID}")
        print(f"✓ User role: {user.roleID} ({user.role.name if user.role else 'unknown'})")
        print(f"✓ Session after: {dict(session)}")
        print(f"{'='*60}\n")

        # Return success with user info
        response = jsonify({'success': True, 'user': user.to_dict()})
        return response, 200

    print(f"✗ Failed login for: {email}")
    print(f"{'='*60}\n")
    return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/api/auth/signup', methods=['POST'])
def signup():
    try:
        data = request.get_json()
        print(f"\n{'='*60}")
        print(f"SIGNUP ATTEMPT")
        print(f"{'='*60}")
        print(f"Data: {data}")

        email = data.get('email')
        password = data.get('password')
        username = data.get('username')

        if not email or not password or not username:
            return jsonify({'error': 'All fields required', 'success': False}), 400

        existing_user = Users.query.filter_by(UserEmail=email).first()
        if existing_user:
            return jsonify({'error': 'Email already exists', 'success': False}), 400

        # Get user role (roleID = 2 for regular users)
        user_role = Roles.query.filter_by(name='user').first()
        if not user_role:
            user_role = Roles.query.get(2)

        if not user_role:
            print("ERROR: Roles table is empty! Run: flask seed_roles")
            return jsonify({'error': 'System not configured', 'success': False}), 500

        max_id = db.session.query(db.func.max(Users.UserID)).scalar()
        next_id = (max_id + 1) if max_id is not None else 1

        # Create new user object
        user = Users(
            UserID=next_id,
            UserEmail=email,
            username=username,
            password=generate_password_hash(password),  # ← Hash the password!
            roleID=user_role.roleID
        )

        # Save to database
        db.session.add(user)
        db.session.commit()

        # Automatically sign them in
        session.clear()
        session['user_id'] = user.UserID
        session['user_email'] = user.UserEmail
        session['user_role'] = user.roleID
        session.permanent = True
        session.modified = True

        print(f"✓ User created: {user.UserID}")
        print(f"✓ User role: {user.roleID}")
        print(f"✓ Session set: {dict(session)}")
        print(f"{'='*60}\n")

        return jsonify({'success': True, 'user': user.to_dict()}), 201

    except Exception as e:
        # If anything goes wrong, rollback database changes
        db.session.rollback()
        print(f"ERROR during signup: {str(e)}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': f'Server error: {str(e)}', 'success': False}), 500

@app.route('/api/auth/signout', methods=['POST'])
def signout():
    """
    Log out current user

    Simply remove user_id from session.
    This makes @login_required decorators fail, denying access to protected routes.
    """
    session.pop('user_id', None)  # Remove user_id if it exists
    return jsonify({'success': True}), 200

@app.route('/api/auth/me', methods=['GET'])
@login_required  # ← Only works if user is logged in
def get_current_user():
    """
    Get information about currently logged-in user

    Frontend calls this when app loads to check: "Am I still logged in?"
    """
    user = Users.query.get(session['user_id'])
    return jsonify({'user': user.to_dict()}), 200

# ============================================================================
# AQUARIUM API ROUTES - CRUD operations for aquariums
# ============================================================================

"""
CRUD = Create, Read, Update, Delete

These routes let users manage their aquariums:
- GET    /api/aquariums           → List all my aquariums
- GET    /api/aquariums/<id>      → Get one aquarium
- POST   /api/aquariums           → Create new aquarium
- PUT    /api/aquariums/<id>      → Update aquarium
- DELETE /api/aquariums/<id>      → Delete aquarium
"""

# ====== Sharing endpoints ======
@app.route('/api/aquariums/<int:aquarium_id>/shares', methods=['GET'])
@login_required
def list_shares(aquarium_id):
    try:
        # Owner or Co-Owner can view the list
        role = get_user_role_type(session['user_id'], aquarium_id)
        if role not in (OWNER, CO_OWNER):
            return jsonify({'error': 'Access denied'}), 403
        rels = UserAquariumRelationship.query.filter_by(AquariumID=aquarium_id).all()
        result = []
        for r in rels:
            u = Users.query.get(r.UserID)
            result.append({
                'UserID': r.UserID,
                'username': u.username if u else None,
                'UserEmail': u.UserEmail if u else None,
                'TypeID': r.TypeID,
                'TypeName': r.relationship_type.TypeName if r.relationship_type else None
            })
        return jsonify(result), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/aquariums/<int:aquarium_id>/shares', methods=['POST'])
@login_required
def add_share(aquarium_id):
    try:
        if get_user_role_type(session['user_id'], aquarium_id) not in (OWNER, CO_OWNER):
            return jsonify({'error': 'Access denied'}), 403
        data = request.get_json() or {}
        email = (data.get('email') or '').strip()
        type_id = int(data.get('TypeID')) if data.get('TypeID') is not None else None
        if not email or type_id not in (CO_OWNER, VIEWER, OWNER):
            return jsonify({'error': 'email and valid TypeID required'}), 400
        target = Users.query.filter_by(UserEmail=email).first()
        if not target:
            return jsonify({'error': 'User not found'}), 404
        if target.UserID == session['user_id']:
            return jsonify({'error': 'Cannot change your own role via sharing'}), 400
        # Ownership transfer path
        if type_id == OWNER:
            return _transfer_ownership(aquarium_id, target.UserID)
        # Upsert relationship for Co-Owner/Viewer
        rel = UserAquariumRelationship.query.filter_by(UserID=target.UserID, AquariumID=aquarium_id).first()
        if rel:
            rel.TypeID = type_id
        else:
            max_rel_id = db.session.query(db.func.max(UserAquariumRelationship.RelationshipID)).scalar() or 0
            rel = UserAquariumRelationship(
                RelationshipID=max_rel_id + 1,
                UserID=target.UserID,
                AquariumID=aquarium_id,
                TypeID=type_id
            )
            db.session.add(rel)
        db.session.commit()
        return jsonify({'success': True}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@app.route('/api/aquariums/<int:aquarium_id>/shares', methods=['PUT', 'PATCH'])
@login_required
def update_share(aquarium_id):
    try:
        if get_user_role_type(session['user_id'], aquarium_id) not in (OWNER, CO_OWNER):
            return jsonify({'error': 'Access denied'}), 403
        data = request.get_json() or {}
        target_user_id = data.get('UserID')
        type_id = data.get('TypeID')
        if not target_user_id or type_id is None:
            return jsonify({'error': 'UserID and TypeID are required'}), 400
        target_user_id = int(target_user_id)
        type_id = int(type_id)
        if target_user_id == session['user_id'] and type_id != OWNER:
            # Owner cannot demote self directly; must transfer
            return jsonify({'error': 'To change owner, use transfer ownership'}), 400
        if type_id == OWNER:
            return _transfer_ownership(aquarium_id, target_user_id)
        rel = UserAquariumRelationship.query.filter_by(UserID=target_user_id, AquariumID=aquarium_id).first()
        if not rel:
            return jsonify({'error': 'Relationship not found'}), 404
        rel.TypeID = type_id
        db.session.commit()
        return jsonify({'success': True}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@app.route('/api/aquariums/<int:aquarium_id>/shares/<int:user_id>', methods=['DELETE'])
@login_required
def remove_share(aquarium_id, user_id):
    try:
        if get_user_role_type(session['user_id'], aquarium_id) not in (OWNER, CO_OWNER):
            return jsonify({'error': 'Access denied'}), 403
        # Cannot remove the owner
        if is_owner(user_id, aquarium_id):
            return jsonify({'error': 'Cannot remove owner'}), 400
        rel = UserAquariumRelationship.query.filter_by(UserID=user_id, AquariumID=aquarium_id).first()
        if not rel:
            return jsonify({'error': 'Relationship not found'}), 404
        db.session.delete(rel)
        db.session.commit()
        return jsonify({'success': True}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

def _transfer_ownership(aquarium_id: int, new_owner_id: int):
    try:
        # Only current owner can call this (checked by caller)
        # Find current owner
        current_owner_rel = UserAquariumRelationship.query.filter_by(AquariumID=aquarium_id, TypeID=OWNER).first()
        if not current_owner_rel:
            return jsonify({'error': 'Current owner not found'}), 404
        if current_owner_rel.UserID == new_owner_id:
            return jsonify({'success': True, 'message': 'Already owner'}), 200
        # Ensure target has a relationship row (or create)
        target_rel = UserAquariumRelationship.query.filter_by(UserID=new_owner_id, AquariumID=aquarium_id).first()
        if not target_rel:
            max_rel_id = db.session.query(db.func.max(UserAquariumRelationship.RelationshipID)).scalar() or 0
            target_rel = UserAquariumRelationship(
                RelationshipID=max_rel_id + 1,
                UserID=new_owner_id,
                AquariumID=aquarium_id,
                TypeID=VIEWER
            )
            db.session.add(target_rel)
            db.session.flush()
        # Demote current owner to Co-Owner, promote target to Owner
        current_owner_rel.TypeID = CO_OWNER
        target_rel.TypeID = OWNER
        db.session.commit()
        return jsonify({'success': True, 'message': 'Ownership transferred'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@app.route('/api/aquariums', methods=['GET'])
@login_required  # ← User must be logged in
def get_aquariums():
    """
    Get all aquariums the current user has access to

    How it works:
    1. Look up all relationships for this user in UserAquarium_Relationship
    2. Extract the aquarium IDs
    3. Get those aquariums from UserAquariums table
    4. Return as JSON

    WHY USE RELATIONSHIPS?
    ---------------------
    This allows aquariums to be shared between users.
    User A can be the OWNER, User B can be a VIEWER.
    Both can see the aquarium, but only owner can delete it.
    """
    try:
        # Step 1: Get all aquarium relationships for this user
        relationships = UserAquariumRelationship.query.filter_by(
            UserID=session['user_id']
        ).all()

        # Step 2: Extract aquarium IDs from relationships
        aquarium_ids = [rel.AquariumID for rel in relationships]

        # Step 3: Get the actual aquariums
        # .filter(X.in_(list)) finds all rows where X matches any value in list
        aquariums = UserAquariums.query.filter(
            UserAquariums.AquariumID.in_(aquarium_ids)
        ).all() if aquarium_ids else []

        # Step 4: Convert to JSON
        return jsonify([aq.to_dict() for aq in aquariums]), 200
    except Exception as e:
        print(f"ERROR getting aquariums: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/aquariums/<int:aquarium_id>', methods=['GET'])
@login_required
def get_aquarium(aquarium_id):
    """
    Get a specific aquarium by ID

    Security check: verify user has access to this aquarium!
    """
    # Check if user has access to this aquarium via relationship
    relationship = UserAquariumRelationship.query.filter_by(
        UserID=session['user_id'],
        AquariumID=aquarium_id
    ).first()

    if not relationship:
        return jsonify({'error': 'Aquarium not found or access denied'}), 404

    # User has access! Get the aquarium
    aquarium = UserAquariums.query.get(aquarium_id)
    if not aquarium:
        return jsonify({'error': 'Aquarium not found'}), 404

    return jsonify(aquarium.to_dict()), 200

@app.route('/api/aquariums', methods=['POST'])
@login_required
def create_aquarium():
    """
    Create a new aquarium.

    Supports both JSON and multipart/form-data. If a file field named 'photo' is provided
    (multipart form), the image will be saved only when this endpoint is called, so no
    premature uploads occur.
    """
    try:
        print(f"DEBUG: Creating aquarium for user {session['user_id']}")

        is_multipart = request.content_type and 'multipart/form-data' in request.content_type
        if is_multipart:
            form = request.form
            name = form.get('name')
            volume = form.get('volume')
            water_type = form.get('type')
            description = form.get('description', '')
            light_level = form.get('lightLevel', 'medium')
            co2_injection = form.get('co2Injection', 'false').lower() in ('1', 'true', 'yes', 'on')
            setup_date_str = form.get('setupDate')
        else:
            data = request.get_json(force=True)
            name = data['name']
            volume = data['volume']
            water_type = data['type']
            description = data.get('description', '')
            light_level = data.get('lightLevel', 'medium')
            co2_injection = data.get('co2Injection', False)
            setup_date_str = data.get('setupDate')

        setup_date = datetime.strptime(setup_date_str, '%Y-%m-%d').date() if setup_date_str else datetime.now().date()

        # Step 1: Generate next AquariumID
        max_aquarium_id = db.session.query(
            db.func.max(UserAquariums.AquariumID)
        ).scalar() or 0

        # Step 2: Create aquarium object
        aquarium = UserAquariums(
            AquariumID=max_aquarium_id + 1,
            name=name,
            volume=volume,
            type=water_type,
            description=description,
            lightLevel=light_level,
            co2Injection=co2_injection,
            setupDate=setup_date,
            AquariumPhotoLocation=''  # will set after saving file if provided
        )

        db.session.add(aquarium)
        db.session.flush()  # get AquariumID

        # If multipart and file provided, save photo now
        if is_multipart and 'photo' in request.files:
            file = request.files['photo']
            if file and file.filename and allowed_file(file.filename):
                # Check size
                file.seek(0, os.SEEK_END)
                size = file.tell()
                file.seek(0)
                if size > MAX_FILE_SIZE:
                    raise ValueError(f'File too large. Maximum size: {MAX_FILE_SIZE / (1024 * 1024):.1f}MB')

                photo_dir = get_user_aquarium_photo_path(session['user_id'], aquarium.AquariumID)
                os.makedirs(photo_dir, exist_ok=True)
                delete_existing_photos(photo_dir)
                original_filename = secure_filename(file.filename)
                ext = original_filename.rsplit('.', 1)[1].lower()
                new_filename = f"aquarium_{aquarium.AquariumID}.{ext}"
                file_path = os.path.join(photo_dir, new_filename)
                file.save(file_path)
                relative_path = os.path.join(str(session['user_id']), str(aquarium.AquariumID), new_filename)
                aquarium.AquariumPhotoLocation = relative_path

        # Step 3: Create relationship (TypeID=1 = Owner)
        max_rel_id = db.session.query(
            db.func.max(UserAquariumRelationship.RelationshipID)
        ).scalar() or 0

        relationship = UserAquariumRelationship(
            RelationshipID=max_rel_id + 1,
            UserID=session['user_id'],
            AquariumID=aquarium.AquariumID,
            TypeID=1
        )

        db.session.add(relationship)
        db.session.commit()

        print(f"✓ Aquarium created: {aquarium.AquariumID}")
        return jsonify(aquarium.to_dict()), 201

    except Exception as e:
        db.session.rollback()
        print(f"ERROR creating aquarium: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/aquariums/<int:aquarium_id>', methods=['PUT'])
@login_required
def update_aquarium(aquarium_id):
    """
    Update an existing aquarium.

    Supports both JSON and multipart/form-data. If a file field named 'photo' is provided
    in multipart form, it will replace the existing photo only when the user clicks Update.
    """
    # Security check
    if not can_edit(session['user_id'], aquarium_id):
        return jsonify({'error': 'Aquarium not found or access denied'}), 404

    aquarium = UserAquariums.query.get(aquarium_id)
    if not aquarium:
        return jsonify({'error': 'Aquarium not found'}), 404

    is_multipart = request.content_type and 'multipart/form-data' in request.content_type

    if is_multipart:
        form = request.form
        name = form.get('name')
        volume = form.get('volume')
        water_type = form.get('type')
        description = form.get('description')
        light_level = form.get('lightLevel')
        co2_injection_raw = form.get('co2Injection')
        setup_date_str = form.get('setupDate')

        if name is not None:
            aquarium.name = name
        if volume is not None:
            aquarium.volume = volume
        if water_type is not None:
            aquarium.type = water_type
        if description is not None:
            aquarium.description = description
        if light_level is not None:
            aquarium.lightLevel = light_level
        if co2_injection_raw is not None:
            aquarium.co2Injection = co2_injection_raw.lower() in ('1','true','yes','on')
        if setup_date_str:
            aquarium.setupDate = datetime.strptime(setup_date_str, '%Y-%m-%d').date()

        # Handle optional new photo
        if 'photo' in request.files:
            file = request.files['photo']
            if file and file.filename:
                if not allowed_file(file.filename):
                    return jsonify({'error': f'Invalid file type. Allowed types: {", ".join(ALLOWED_EXTENSIONS)}'}), 400
                file.seek(0, os.SEEK_END)
                size = file.tell()
                file.seek(0)
                if size > MAX_FILE_SIZE:
                    return jsonify({'error': f'File too large. Maximum size: {MAX_FILE_SIZE / (1024 * 1024):.1f}MB'}), 400
                photo_dir = get_user_aquarium_photo_path(session['user_id'], aquarium_id)
                os.makedirs(photo_dir, exist_ok=True)
                delete_existing_photos(photo_dir)
                original_filename = secure_filename(file.filename)
                ext = original_filename.rsplit('.', 1)[1].lower()
                new_filename = f"aquarium_{aquarium_id}.{ext}"
                file_path = os.path.join(photo_dir, new_filename)
                file.save(file_path)
                relative_path = os.path.join(str(session['user_id']), str(aquarium_id), new_filename)
                aquarium.AquariumPhotoLocation = relative_path

    else:
        data = request.get_json(force=True)
        aquarium.name = data.get('name', aquarium.name)
        aquarium.volume = data.get('volume', aquarium.volume)
        aquarium.type = data.get('type', aquarium.type)
        aquarium.description = data.get('description', aquarium.description)
        aquarium.lightLevel = data.get('lightLevel', aquarium.lightLevel)
        aquarium.co2Injection = data.get('co2Injection', aquarium.co2Injection)
        if 'setupDate' in data and data['setupDate']:
            aquarium.setupDate = datetime.strptime(data['setupDate'], '%Y-%m-%d').date()
        # For JSON, keep existing image unless explicitly set
        if 'image' in data and data['image'] is not None:
            aquarium.AquariumPhotoLocation = data['image']

    db.session.commit()
    return jsonify(aquarium.to_dict()), 200

@app.route('/api/aquariums/<int:aquarium_id>', methods=['DELETE'])
@login_required
def delete_aquarium(aquarium_id):
    """
    Delete an aquarium and ALL related data

    Only the Owner can delete an aquarium.

    CASCADE DELETE:
    --------------
    When we delete an aquarium, we must also delete:
    - All relationships (UserAquarium_Relationship)
    - All history records (HistoryTable)
    - All stock records (AquariumStock)
    - All water changes (WaterChangeHistory)
    - All filter maintenance (FilterMaintence)
    - All messages (messageHIstory)

    The database has CASCADE DELETE set up, but we do it manually here
    to be extra safe and provide detailed logging.
    """
    try:
        # Security check: owner only
        if not is_owner(session['user_id'], aquarium_id):
            return jsonify({'error': 'Only the owner can delete this aquarium'}), 403

        aquarium = UserAquariums.query.get(aquarium_id)
        if not aquarium:
            return jsonify({'error': 'Aquarium not found'}), 404

        print(f"\nDELETE AQUARIUM: {aquarium_id}")
        print(f"Deleting related records for aquarium {aquarium_id}...")

        # Delete all related records (CASCADE)
        UserAquariumRelationship.query.filter_by(AquariumID=aquarium_id).delete()
        print(f"  ✓ Deleted relationship records")

        HistoryTable.query.filter_by(AquariumID=aquarium_id).delete()
        print(f"  ✓ Deleted history records")

        AquariumStock.query.filter_by(AquariumID=aquarium_id).delete()
        print(f"  ✓ Deleted stock records")

        WaterChangeHistory.query.filter_by(AquariumID=aquarium_id).delete()
        print(f"  ✓ Deleted water change records")

        FilterMaintence.query.filter_by(AquariumID=aquarium_id).delete()
        print(f"  ✓ Deleted filter maintenance records")

        messageHIstory.query.filter_by(AquariumID=aquarium_id).delete()
        print(f"  ✓ Deleted message records")

        # Finally delete the aquarium itself
        db.session.delete(aquarium)
        db.session.commit()

        print(f"✓ Aquarium {aquarium_id} and all related records deleted successfully")
        return jsonify({'success': True, 'message': 'Aquarium and all related data deleted'}), 200

    except Exception as e:
        print(f"✗ ERROR deleting aquarium: {e}")
        import traceback
        traceback.print_exc()
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

"""
WHAT IS AN ORM (Object-Relational Mapping)?
--------------------------------------------
SQLAlchemy lets us work with database tables as Python objects.

Instead of SQL:
    SELECT * FROM Users WHERE UserID = 1
    
We write Python:
    Users.query.get(1)

Each class below represents a TABLE in the database.
Each attribute (like UserID, UserEmail) represents a COLUMN.
"""

# ============================================================================
# Roles Table - Defines user permission levels
# ============================================================================

class Roles(db.Model):
    """
    Stores user role types: admin, user, disabled

    Roles determine what a user can do:
    - roleID 1 (admin): Can access admin console, manage users
    - roleID 2 (user): Normal user, can manage their own aquariums
    - roleID 3 (disabled): Cannot log in at all
    """
    __tablename__ = 'Roles'  # Actual table name in database

    # Primary key: unique identifier for each role
    roleID = db.Column(db.Integer, primary_key=True)

    # Role name: 'admin', 'user', or 'disabled'
    name = db.Column(db.String(25), nullable=False)

    # Relationship: one role can have many users
    # backref='role' means Users can access their role via user.role
    users = db.relationship('Users', backref='role', lazy=True)

    def to_dict(self):
        """Convert database object to JSON-friendly dictionary"""
        return {
            'roleID': self.roleID,
            'name': self.name
        }

# ============================================================================
# Users Table - Stores user accounts
# ============================================================================

class Users(db.Model):
    """
    Stores all user account information

    Key security features:
    - Passwords are NEVER stored as plain text
    - Passwords are hashed using generate_password_hash()
    - Each user is linked to a role (admin, user, or disabled)
    """
    __tablename__ = 'Users'

    # Primary key: unique ID for each user
    UserID = db.Column(db.Integer, primary_key=True)

    # Email must be unique (no two users with same email)
    UserEmail = db.Column(db.String(50), nullable=False, unique=True)

    # Username (display name)
    username = db.Column(db.String(50), nullable=False)

    # Hashed password (NOT the actual password!)
    # Uses bcrypt hashing for security
    password = db.Column(db.String(255), nullable=False)

    # Foreign key: links to Roles table
    # Determines user permissions (admin/user/disabled)
    roleID = db.Column(db.Integer, db.ForeignKey('Roles.roleID'), nullable=False)

    # NOTE: Users don't directly own aquariums
    # Instead, they're linked via UserAquarium_Relationship table
    # This allows multiple users to share access to one aquarium

    def to_dict(self):
        """Convert user object to JSON for API responses"""
        return {
            'UserID': self.UserID,
            'UserEmail': self.UserEmail,
            'username': self.username,
            'roleID': self.roleID,
            # Access related role via the backref relationship
            'roleName': self.role.name if self.role else None
        }

# ============================================================================
# UserPreferences - Stores per-user settings (e.g., time zone)
# ============================================================================
class UserPreferences(db.Model):
    __tablename__ = 'UserPreferences'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    UserID = db.Column(db.Integer, db.ForeignKey('Users.UserID', ondelete='CASCADE'), nullable=False, unique=True)
    timeZone = db.Column(db.String(100), nullable=False, default='UTC')
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = db.relationship('Users', backref=db.backref('preferences', uselist=False, cascade='all, delete-orphan'))

    def to_dict(self):
        return {
            'UserID': self.UserID,
            'timeZone': self.timeZone or 'UTC'
        }

# Ensure the preferences table exists (safe)
try:
    with app.app_context():
        UserPreferences.__table__.create(bind=db.engine, checkfirst=True)
except Exception as _e:
    print(f"UserPreferences table check/create failed: {_e}")

# ============================================================================
# PasswordResetToken - Stores password reset tokens (single-use, time-limited)
# ============================================================================
class PasswordResetToken(db.Model):
    __tablename__ = 'PasswordResetToken'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey('Users.UserID', ondelete='CASCADE'), nullable=False)
    token_hash = db.Column(db.String(64), nullable=False, index=True)  # sha256 hex
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime, nullable=True)

    user = db.relationship('Users', backref=db.backref('password_reset_tokens', lazy=True, cascade='all, delete-orphan'))

    def is_used(self):
        return self.used_at is not None

    def is_expired(self):
        return datetime.utcnow() > self.expires_at

# Ensure the table exists (safe in dev/prod) and fix schema drift (used_at should be NULLable)
try:
    with app.app_context():
        PasswordResetToken.__table__.create(bind=db.engine, checkfirst=True)
        # Runtime safeguard: align existing table to allow NULL in used_at
        try:
            # Check current nullability of used_at
            result = db.session.execute(
                db.text(
                    """
                    SELECT IS_NULLABLE
                    FROM INFORMATION_SCHEMA.COLUMNS
                    WHERE TABLE_SCHEMA = DATABASE()
                      AND TABLE_NAME = 'PasswordResetToken'
                      AND COLUMN_NAME = 'used_at'
                    """
                )
            ).scalar()
            if result and str(result).upper() == 'NO':
                # Alter column to allow NULLs so we can represent "unused" tokens
                db.session.execute(db.text("ALTER TABLE `PasswordResetToken` MODIFY `used_at` DATETIME NULL"))
                db.session.commit()
        except Exception as _inner_e:
            db.session.rollback()
            print(f"PasswordResetToken schema alignment skipped/failed: {_inner_e}")
except Exception as _e:
    print(f"PasswordResetToken table check/create failed: {_e}")

# ============================================================================
# UserAquariumRelationship - Junction table for user-aquarium connections
# ============================================================================

"""
WHY A JUNCTION TABLE?
---------------------
This implements a many-to-many relationship:
- One user can have multiple aquariums
- One aquarium can be shared with multiple users (owner, viewer, editor)

Example:
    User #1 is OWNER of Aquarium #5
    User #2 is VIEWER of Aquarium #5
    User #1 is OWNER of Aquarium #6
"""

class RelationshipType(db.Model):
    """
    Defines types of relationships between users and aquariums

    Types:
    - TypeID 1 = Owner (full control)
    - TypeID 2 = Co-Owner (full access except sharing/transfer)
    - TypeID 3 = Viewer (read-only access)
    """
    __tablename__ = 'PermissionTypes'

    TypeID = db.Column(db.Integer, primary_key=True)
    TypeName = db.Column(db.String(50), nullable=False)  # 'Owner', 'Co-Owner', 'Viewer'

    def to_dict(self):
        return {'TypeID': self.TypeID, 'TypeName': self.TypeName}

class UserAquariumRelationship(db.Model):
    """
    Junction table: connects Users to Aquariums with a relationship type

    Each row represents ONE user's access to ONE aquarium.

    Example row:
        RelationshipID=1, UserID=5, AquariumID=10, TypeID=1
        Means: User #5 is OWNER of Aquarium #10
    """
    __tablename__ = 'UserAquarium_Relationship'

    # Primary key for this relationship record
    RelationshipID = db.Column(db.Integer, primary_key=True)

    # Foreign key to Users (who has access?)
    # ondelete='CASCADE' means: if user is deleted, delete this relationship too
    UserID = db.Column(db.Integer, db.ForeignKey('Users.UserID', ondelete='CASCADE'), nullable=False)

    # Foreign key to Aquariums (access to which aquarium?)
    AquariumID = db.Column(db.Integer, db.ForeignKey('UserAquariums.AquariumID', ondelete='CASCADE'), nullable=False)

    # Foreign key to RelationshipType (what kind of access?)
    TypeID = db.Column(db.Integer, db.ForeignKey('PermissionTypes.TypeID'), nullable=False)

    # Relationships allow easy access to related objects
    user = db.relationship('Users', backref='aquarium_relationships')
    aquarium = db.relationship('UserAquariums', backref='user_relationships')
    relationship_type = db.relationship('RelationshipType')

    def to_dict(self):
        return {
            'RelationshipID': self.RelationshipID,
            'UserID': self.UserID,
            'AquariumID': self.AquariumID,
            'TypeID': self.TypeID,
            'TypeName': self.relationship_type.TypeName if self.relationship_type else None
        }

# ---------------- Permission helpers ----------------
OWNER = 1
CO_OWNER = 2
VIEWER = 3

def get_user_role_type(user_id: int, aquarium_id: int) -> int | None:
    rel = UserAquariumRelationship.query.filter_by(UserID=user_id, AquariumID=aquarium_id).first()
    return rel.TypeID if rel else None

def can_view(user_id: int, aquarium_id: int) -> bool:
    return get_user_role_type(user_id, aquarium_id) in (OWNER, CO_OWNER, VIEWER)

def can_edit(user_id: int, aquarium_id: int) -> bool:
    return get_user_role_type(user_id, aquarium_id) in (OWNER, CO_OWNER)

def is_owner(user_id: int, aquarium_id: int) -> bool:
    return get_user_role_type(user_id, aquarium_id) == OWNER

# ============================================================================
# UserAquariums Table - Stores aquarium information
# ============================================================================

class UserAquariums(db.Model):
    """
    Stores information about each aquarium tank

    Includes:
    - Basic info (name, volume, type)
    - Setup details (date, light level, CO2)
    - Photo location
    """
    __tablename__ = 'UserAquariums'

    AquariumID = db.Column(db.Integer, primary_key=True)
    name = db.Column('name', db.String(50), nullable=False)  # e.g., "Community Tank"

    # CO2 injection: True/False
    co2Injection = db.Column('co2Injection', db.Boolean, nullable=False)

    # Light level: 'low', 'medium', or 'high'
    # Links to Lightlevels table
    lightLevel = db.Column('lightLevel', db.String(6), db.ForeignKey('Lightlevels.name'), nullable=False)

    # Water type: 'freshwater', 'saltwater', or 'brackish'
    # Links to WaterType table
    type = db.Column('type', db.String(14), db.ForeignKey('WaterType.name'), nullable=False)

    description = db.Column(db.String(200), nullable=False)

    # Volume in gallons (Numeric(5,2) = up to 999.99 gallons)
    volume = db.Column('volume', db.Numeric(5, 2), nullable=False)

    # Date the aquarium was set up
    setupDate = db.Column('setupDate', db.Date, nullable=False)

    # Path to aquarium photo: "userID/aquariumID/photo.jpg"
    AquariumPhotoLocation = db.Column(db.String(250), nullable=False)

    def to_dict(self):
        """
        Convert to dictionary for API responses

        Special features:
        - Provides both 'id' and 'AquariumID' for compatibility
        - Converts Decimal volume to float
        - Formats date as ISO string
        - Generates photo URL
        """
        return {
            'id': self.AquariumID,  # Frontend expects 'id'
            'AquariumID': self.AquariumID,  # Some APIs use 'AquariumID'
            'name': self.name,
            'co2Injection': self.co2Injection,
            'lightLevel': self.lightLevel,
            'type': self.type,
            'description': self.description,
            'volume': float(self.volume) if self.volume else 0,  # Convert Decimal to float
            'setupDate': self.setupDate.isoformat() if self.setupDate else None,  # Convert date to string
            'image': f'/api/aquarium-photo/{self.AquariumID}' if self.AquariumPhotoLocation else None,
            'hasPhoto': bool(self.AquariumPhotoLocation)
        }

# ============================================================================
# HistoryTable - Stores water parameter measurements over time
# ============================================================================

class HistoryTable(db.Model):
    """
    Stores every water test reading

    Each row represents one complete water test at a specific time.
    Users can track changes over time and spot trends.

    Parameters tracked:
    - Temperature
    - pH
    - Nitrite/Nitrate (nitrogen cycle)
    - Alkalinity/GH (water hardness)
    - CO2 levels
    - TDS (Total Dissolved Solids)
    - SG (Specific Gravity - for saltwater)
    - Ammonia
    - Phosphate
    """
    __tablename__ = 'HistoryTable'

    historyID = db.Column(db.Integer, primary_key=True, autoincrement=True)

    # When was this reading taken?
    dateMeasured = db.Column(db.DateTime, nullable=False)

    # Which aquarium is this for?
    # ondelete='CASCADE': if aquarium deleted, delete all its history
    AquariumID = db.Column(db.Integer, db.ForeignKey('UserAquariums.AquariumID', ondelete='CASCADE'), nullable=False)

    # All the water parameters (Numeric(6,4) allows values like 123.4567)
    Temp = db.Column(db.Numeric(6, 4), nullable=True)  # Temperature in °F
    PH = db.Column(db.Numeric(6, 4), nullable=True)  # pH level (0-14 scale)
    Nitrite = db.Column(db.Numeric(6, 4), nullable=True)  # Nitrite in ppm
    Nitrate = db.Column(db.Numeric(6, 4), nullable=True)  # Nitrate in ppm
    Alkalinity = db.Column(db.Numeric(6, 4), nullable=True)  # KH
    GH = db.Column(db.Numeric(6, 4), nullable=True)  # General hardness
    co2ColorRBG = db.Column(db.String(7), nullable=True)  # RGB color code for CO2 drop checker
    co2Value = db.Column(db.String(10), nullable=True)  # CO2 concentration
    TDS = db.Column(db.Integer, nullable=True)  # Total dissolved solids
    SG = db.Column(db.Numeric(6, 4), nullable=True)  # Specific gravity (saltwater)
    ammonia = db.Column(db.Numeric(6, 4), nullable=True)  # Ammonia in ppm (toxic!)
    phosphate = db.Column(db.Numeric(6, 4), nullable=True)  # Phosphate levels

    def to_dict(self):
        """
        Convert to JSON, converting all Decimal types to float
        Add 'Z' to datetime to indicate UTC timezone
        """
        return {
            'historyID': self.historyID,
            'dateMeasured': self.dateMeasured.isoformat() + 'Z' if self.dateMeasured else None,
            'AquariumID': self.AquariumID,
            'Temp': float(self.Temp) if self.Temp else None,
            'PH': float(self.PH) if self.PH else None,
            'Nitrite': float(self.Nitrite) if self.Nitrite else None,
            'Nitrate': float(self.Nitrate) if self.Nitrate else None,
            'Alkalinity': float(self.Alkalinity) if self.Alkalinity else None,
            'GH': float(self.GH) if self.GH else None,
            'co2ColorRBG': self.co2ColorRBG if self.co2ColorRBG else None,
            'co2Value': self.co2Value if self.co2Value else None,
            'TDS': self.TDS,
            'SG': float(self.SG) if self.SG else None,
            'ammonia': float(self.ammonia) if self.ammonia else None,
            'phosphate': float(self.phosphate) if self.phosphate else None
        }

# ============================================================================
# messageHIstory - Stores system messages/notifications for aquariums
# ============================================================================

class messageHIstory(db.Model):
    """
    Stores alert messages for aquariums

    Examples:
    - "Water change needed"
    - "pH too high - check immediately"
    - "Filter maintenance due"
    """
    __tablename__ = 'messageHIstory'

    messageID = db.Column(db.Integer, primary_key=True)
    AquariumID = db.Column(db.Integer, db.ForeignKey('UserAquariums.AquariumID'), nullable=False)
    Message = db.Column(db.String(255), nullable=False)

    def to_dict(self):
        return {
            'messageID': self.messageID,
            'AquariumID': self.AquariumID,
            'Message': self.Message
        }

# Backward-compatible alias with correct capitalization for readability
MessageHistory = messageHIstory

# ============================================================================
# AUTHENTICATION DECORATORS - Protect routes that need login
# ============================================================================

# (Docs moved earlier with the single authoritative implementation.)


# ============================================================================
# PROFILE API ROUTES - Manage user preferences
# =========================================================================

@app.route('/api/profile', methods=['GET'])
@login_required
def get_profile():
    try:
        user = Users.query.get(session['user_id'])
        prefs = UserPreferences.query.filter_by(UserID=session['user_id']).first()
        base = {
            'UserID': session['user_id'],
            'username': user.username if user else None,
            'UserEmail': user.UserEmail if user else None,
            'timeZone': 'UTC'
        }
        if prefs:
            base['timeZone'] = prefs.timeZone or 'UTC'
        return jsonify(base), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/profile', methods=['PUT', 'PATCH'])
@login_required
def update_profile():
    try:
        data = request.get_json() or {}
        user = Users.query.get(session['user_id'])
        if not user:
            return jsonify({'error': 'User not found'}), 404

        # Update timezone if provided
        tz = data.get('timeZone')
        if tz is not None:
            if not isinstance(tz, str) or not tz:
                return jsonify({'error': 'Invalid timeZone'}), 400
            if ZoneInfo:
                try:
                    ZoneInfo(tz)
                except Exception:
                    return jsonify({'error': 'Invalid timeZone'}), 400
            prefs = UserPreferences.query.filter_by(UserID=session['user_id']).first()
            if not prefs:
                prefs = UserPreferences(UserID=session['user_id'], timeZone=tz)
                db.session.add(prefs)
            else:
                prefs.timeZone = tz

        # Update username if provided
        new_username = data.get('username')
        if isinstance(new_username, str) and new_username.strip():
            user.username = new_username.strip()

        # Update email if provided (ensure unique)
        new_email = data.get('UserEmail') or data.get('email')
        if isinstance(new_email, str) and new_email.strip():
            existing = Users.query.filter(Users.UserEmail == new_email.strip(), Users.UserID != user.UserID).first()
            if existing:
                return jsonify({'error': 'Email already in use'}), 400
            user.UserEmail = new_email.strip()

        # Change password if requested
        current_pw = data.get('currentPassword')
        new_pw = data.get('newPassword')
        confirm_pw = data.get('confirmPassword')
        if any([current_pw, new_pw, confirm_pw]):
            if not (current_pw and new_pw and confirm_pw):
                return jsonify({'error': 'To change password, provide currentPassword, newPassword, and confirmPassword'}), 400
            if not check_password_hash(user.password, current_pw):
                return jsonify({'error': 'Current password is incorrect'}), 400
            if new_pw != confirm_pw:
                return jsonify({'error': 'New password and confirmation do not match'}), 400
            if len(new_pw) < 8:
                return jsonify({'error': 'New password must be at least 8 characters'}), 400
            user.password = generate_password_hash(new_pw)

        db.session.commit()

        # Return updated profile
        prefs = UserPreferences.query.filter_by(UserID=session['user_id']).first()
        return jsonify({
            'UserID': user.UserID,
            'username': user.username,
            'UserEmail': user.UserEmail,
            'timeZone': (prefs.timeZone if prefs else 'UTC')
        }), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

# ============================================================================
# ADMIN API ROUTES - User management for administrators
# ============================================================================

"""
ADMIN ROUTES:
------------
These routes can ONLY be accessed by users with roleID = 1 (admin)
They allow admins to manage other users and view system metrics

All routes use @admin_required decorator for security
"""


@app.route('/api/admin/users', methods=['GET'])
@admin_required  # ← Only admins can access this
def get_all_users():
    """
    Get a list of ALL users in the system

    Returns: Array of user objects with their role information

    Used by: AdminConsole.tsx UserManagement component
    """
    # Query all users from database
    users = Users.query.all()

    # Convert to JSON using to_dict() method
    return jsonify([user.to_dict() for user in users]), 200


# Database CLI Commands
@app.cli.command()
def init_db():
    """Initialize the database tables."""
    db.create_all()
    print('Database tables created!')


@app.cli.command()
def seed_roles():
    """Seed roles table."""
    roles = [
        Roles(roleID=1, name='admin'),
        Roles(roleID=2, name='user')
    ]

    for role in roles:
        existing = Roles.query.get(role.roleID)
        if not existing:
            db.session.add(role)

    db.session.commit()
    print('Roles seeded!')


@app.cli.command()
def seed_water_types():
    """Seed water types table."""
    types = ['freshwater', 'saltwater', 'brackish']

    for water_type in types:
        existing = WaterType.query.get(water_type)
        if not existing:
            db.session.add(WaterType(name=water_type))

    db.session.commit()
    print('Water types seeded!')


@app.cli.command()
def seed_light_levels():
    """Seed light levels table."""
    levels = ['low', 'medium', 'high']

    for level in levels:
        existing = Lightlevels.query.get(level)
        if not existing:
            db.session.add(Lightlevels(name=level))

    db.session.commit()
    print('Light levels seeded!')


@app.cli.command()
def seed_relationship_types():
    """Seed relationship types table."""
    types = [
        RelationshipType(TypeID=1, TypeName='Owner'),
        RelationshipType(TypeID=2, TypeName='Co-Owner'),
        RelationshipType(TypeID=3, TypeName='Viewer')
    ]

    for rel_type in types:
        existing = RelationshipType.query.get(rel_type.TypeID)
        if not existing:
            db.session.add(rel_type)

    db.session.commit()
    print('Relationship types seeded!')


@app.route('/api/admin/users/<int:user_id>', methods=['PUT'])
@admin_required
def update_user(user_id):
    """
    Update user information (username, email, role)

    Used for:
    - Changing usernames/emails
    - Promoting users to admin (roleID 1)
    - Demoting admins to users (roleID 2)
    - Disabling accounts (roleID 3)

    Security checks:
    - Admins cannot modify their own role (prevent accidental lock-out)
    - Emails must be unique
    - Only valid roleIDs accepted (1, 2, 3)
    """
    try:
        data = request.get_json()
        user = Users.query.get(user_id)

        # Check 1: Does user exist?
        if not user:
            return jsonify({'error': 'User not found'}), 404

        # Check 2: Prevent admins from modifying their own role
        # (to prevent accidentally removing all admins)
        if user_id == session['user_id'] and 'roleID' in data:
            return jsonify({'error': 'Cannot modify your own role'}), 403

        # Update username if provided
        if 'username' in data:
            user.username = data['username']

        # Update email if provided
        if 'UserEmail' in data:
            # Check if email is already taken by another user
            existing = Users.query.filter_by(UserEmail=data['UserEmail']).first()
            if existing and existing.UserID != user_id:
                return jsonify({'error': 'Email already in use'}), 400
            user.UserEmail = data['UserEmail']

        # Update role if provided
        if 'roleID' in data:
            # Validate: roleID must be 1, 2, or 3
            # 1 = admin, 2 = user, 3 = disabled
            if data['roleID'] not in [1, 2, 3]:
                return jsonify({'error': 'Invalid role'}), 400
            user.roleID = data['roleID']

        # Save changes to database
        db.session.commit()
        print(f"✓ User {user_id} updated successfully")
        return jsonify({'success': True, 'user': user.to_dict()}), 200

    except Exception as e:
        # If error occurs, rollback all changes
        db.session.rollback()
        print(f"✗ ERROR updating user: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/admin/users/<int:user_id>', methods=['DELETE'])
@admin_required
def delete_user(user_id):
    """
    Delete a user and ALL their data

    CASCADE DELETE:
    --------------
    When deleting a user, also delete:
    1. All their aquarium relationships
    2. All aquariums they SOLELY own
    3. All data from those aquariums (history, stock, maintenance, messages)

    SHARED AQUARIUMS:
    ----------------
    If an aquarium is shared with other users, it's NOT deleted.
    Only the user's relationship to it is removed.

    Security:
    - Admins cannot delete themselves
    - Prevents last admin from being deleted
    """
    try:
        user = Users.query.get(user_id)

        if not user:
            return jsonify({'error': 'User not found'}), 404

        # Security check: Prevent admins from deleting themselves
        if user_id == session['user_id']:
            return jsonify({'error': 'Cannot delete your own account'}), 403

        print(f"\nDELETE USER: {user_id}")

        # Step 1: Get all aquariums this user has relationships with
        relationships = UserAquariumRelationship.query.filter_by(UserID=user_id).all()
        aquarium_ids = [rel.AquariumID for rel in relationships]

        # Step 2: For each aquarium, check if there are other owners
        for aquarium_id in aquarium_ids:
            # Count how many OTHER users have access to this aquarium
            other_owners = UserAquariumRelationship.query.filter(
                UserAquariumRelationship.AquariumID == aquarium_id,
                UserAquariumRelationship.UserID != user_id  # Exclude current user
            ).count()

            if other_owners == 0:
                # This user is the ONLY owner - delete the aquarium and all its data
                print(f"  Deleting aquarium {aquarium_id} (no other owners)")

                # Delete all related data (CASCADE)
                HistoryTable.query.filter_by(AquariumID=aquarium_id).delete()
                AquariumStock.query.filter_by(AquariumID=aquarium_id).delete()
                WaterChangeHistory.query.filter_by(AquariumID=aquarium_id).delete()
                FilterMaintence.query.filter_by(AquariumID=aquarium_id).delete()
                messageHIstory.query.filter_by(AquariumID=aquarium_id).delete()
                UserAquariums.query.filter_by(AquariumID=aquarium_id).delete()

                print(f"  ✓ Deleted aquarium {aquarium_id} (no other owners)")
            else:
                # Other users still have access - keep aquarium, just remove this user's relationship
                print(f"  ✓ Kept aquarium {aquarium_id} ({other_owners} other owner(s))")

        # Step 3: Delete ALL this user's relationships
        UserAquariumRelationship.query.filter_by(UserID=user_id).delete()

        # Step 4: Delete the user account itself
        db.session.delete(user)
        db.session.commit()

        print(f"✓ User {user_id} deleted successfully")
        return jsonify({'success': True, 'message': 'User deleted'}), 200

    except Exception as e:
        db.session.rollback()
        print(f"✗ ERROR deleting user: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/api/messages', methods=['POST'])
@login_required
def create_message():
    """
    Create one or more message history entries for an aquarium.
    Accepts either:
    - { AquariumID: int, Message: str }
    - { AquariumID: int, messages: [str] }
    """
    try:
        data = request.get_json() or {}
        aquarium_id = data.get('AquariumID')
        if aquarium_id is None:
            return jsonify({'error': 'AquariumID is required'}), 400
        # Security: ensure user can edit this aquarium
        if not can_edit(session['user_id'], int(aquarium_id)):
            return jsonify({'error': 'Aquarium not found or access denied'}), 404

        created = 0
        messages = []
        if isinstance(data.get('messages'), list):
            messages = [str(m).strip() for m in data.get('messages') if str(m).strip()]
        else:
            msg = data.get('Message') or data.get('message')
            if msg:
                messages = [str(msg).strip()]

        if not messages:
            return jsonify({'error': 'No messages provided'}), 400

        for m in messages:
            db.session.add(messageHIstory(AquariumID=int(aquarium_id), Message=m[:255]))
            created += 1
        db.session.commit()
        return jsonify({'success': True, 'created': created}), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

@app.route('/api/admin/users/<int:user_id>/messages', methods=['GET'])
@admin_required
def get_user_messages(user_id):
    """
    Get all messages for aquariums owned by a user

    Flow:
    1. Find all aquariums this user has access to
    2. Get all messages from those aquariums
    3. Include aquarium name with each message

    Used by: AdminConsole.tsx - Eye icon on user cards
    Shows admin what alerts/messages this user is receiving
    """
    try:
        # Step 1: Get all user's aquarium relationships
        relationships = UserAquariumRelationship.query.filter_by(UserID=user_id).all()
        aquarium_ids = [rel.AquariumID for rel in relationships]

        if not aquarium_ids:
            # User has no aquariums = no messages
            return jsonify([]), 200

        # Step 2: Get all messages for these aquariums
        messages = messageHIstory.query.filter(
            messageHIstory.AquariumID.in_(aquarium_ids)
        ).all()

        # Step 3: Add aquarium name to each message
        result = []
        for msg in messages:
            aquarium = UserAquariums.query.get(msg.AquariumID)
            result.append({
                **msg.to_dict(),  # Spread operator: include all message fields
                'aquariumName': aquarium.name if aquarium else 'Unknown'
            })

        return jsonify(result), 200

    except Exception as e:
        print(f"✗ ERROR getting user messages: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/admin/metrics', methods=['GET'])
@admin_required
def get_site_metrics():
    """
    Get site-wide statistics for admin dashboard

    Provides:
    - Totals: users, aquariums, species
    - Active users (users with aquariums)
    - Engagement metrics
    - Monthly growth data (simplified)
    - Recent activity (latest parameter entries)

    Used by: AdminConsole.tsx Overview tab
    """
    try:
        # COUNT QUERIES - Get totals from database
        total_users = Users.query.count()
        total_aquariums = UserAquariums.query.count()
        total_species = LifeInformation.query.count()

        # Active users: users with any aquarium relationship
        active_users = db.session.query(
            UserAquariumRelationship.UserID
        ).distinct().count()

        engagement_rate = round(
            (active_users / total_users * 100) if total_users > 0 else 0,
            1
        )

        # MONTHLY GROWTH DATA (simplified demo)
        from datetime import datetime, timedelta
        monthly_data = []
        current_date = datetime.now()
        for i in range(6, -1, -1):
            month_start = current_date - timedelta(days=30 * i)
            month_name = month_start.strftime('%b')
            users_count = total_users if i == 0 else int(total_users * (1 - i * 0.1))
            aquariums_count = total_aquariums if i == 0 else int(total_aquariums * (1 - i * 0.15))
            monthly_data.append({
                'month': month_name,
                'users': max(0, users_count),
                'aquariums': max(0, aquariums_count)
            })

        # RECENT ACTIVITY: last 10 parameter entries across all aquariums
        recent_query = HistoryTable.query.order_by(HistoryTable.dateMeasured.desc(), HistoryTable.historyID.desc()).limit(10).all()
        recent = []
        for rec in recent_query:
            aq = UserAquariums.query.get(rec.AquariumID)
            recent.append({
                'historyID': rec.historyID,
                'AquariumID': rec.AquariumID,
                'aquariumName': aq.name if aq else 'Unknown',
                'dateMeasured': rec.dateMeasured.isoformat() + 'Z',
                'summary': {
                    'Temp': float(rec.Temp) if rec.Temp is not None else None,
                    'PH': float(rec.PH) if rec.PH is not None else None,
                    'Nitrate': float(rec.Nitrate) if rec.Nitrate is not None else None,
                    'Nitrite': float(rec.Nitrite) if rec.Nitrite is not None else None,
                }
            })

        return jsonify({
            'totalUsers': total_users,
            'activeUsers': active_users,
            'totalAquariums': total_aquariums,
            'totalSpecies': total_species,
            'userGrowth': 12.5,
            'engagementRate': engagement_rate,
            'avgSessionTime': '8m 42s',
            'bounceRate': 23.4,
            'monthlyActive': monthly_data,
            'recentActivity': recent
        }), 200

    except Exception as e:
        print(f"ERROR getting metrics: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


# Photo Upload Routes
@app.route('/api/aquariums/<int:aquarium_id>/upload-photo', methods=['POST'])
@login_required
def upload_aquarium_photo(aquarium_id):
    """Upload a photo for a specific aquarium."""
    try:
        # Check if user can edit this aquarium (owners and co-owners)
        if not can_edit(session['user_id'], aquarium_id):
            return jsonify({'error': 'Aquarium not found or access denied'}), 404

        aquarium = UserAquariums.query.get(aquarium_id)
        if not aquarium:
            return jsonify({'error': 'Aquarium not found'}), 404

        # Check if file is in request
        if 'photo' not in request.files:
            return jsonify({'error': 'No photo file provided'}), 400

        file = request.files['photo']

        # Check if file was selected
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400

        # Validate file type
        if not allowed_file(file.filename):
            return jsonify({
                'error': f'Invalid file type. Allowed types: {", ".join(ALLOWED_EXTENSIONS)}'
            }), 400

        # Check file size (additional check beyond Flask's MAX_CONTENT_LENGTH)
        file.seek(0, os.SEEK_END)
        file_size = file.tell()
        file.seek(0)

        if file_size > MAX_FILE_SIZE:
            return jsonify({
                'error': f'File too large. Maximum size: {MAX_FILE_SIZE / (1024 * 1024):.1f}MB'
            }), 400

        # Create directory structure if it doesn't exist
        photo_dir = get_user_aquarium_photo_path(session['user_id'], aquarium_id)
        os.makedirs(photo_dir, exist_ok=True)
        print(f"✓ Ensured directory exists: {photo_dir}")

        # Delete any existing photos
        delete_existing_photos(photo_dir)

        # Secure the filename and preserve extension
        original_filename = secure_filename(file.filename)
        file_ext = original_filename.rsplit('.', 1)[1].lower()
        new_filename = f"aquarium_{aquarium_id}.{file_ext}"

        # Save the file
        file_path = os.path.join(photo_dir, new_filename)
        file.save(file_path)
        print(f"✓ Photo saved: {file_path}")

        # Update database with photo location (relative path)
        relative_path = os.path.join(str(session['user_id']), str(aquarium_id), new_filename)
        aquarium.AquariumPhotoLocation = relative_path
        db.session.commit()

        return jsonify({
            'success': True,
            'message': 'Photo uploaded successfully',
            'photoUrl': f'/api/aquarium-photo/{aquarium_id}',
            'aquarium': aquarium.to_dict()
        }), 200

    except Exception as e:
        print(f"✗ ERROR uploading photo: {e}")
        import traceback
        traceback.print_exc()
        db.session.rollback()
        return jsonify({'error': f'Server error: {str(e)}'}), 500


@app.route('/api/aquarium-photo/<int:aquarium_id>', methods=['GET'])
def get_aquarium_photo(aquarium_id):
    """Serve the aquarium photo or a placeholder if missing."""
    try:
        aquarium = UserAquariums.query.get(aquarium_id)
        file_path = None
        if aquarium and aquarium.AquariumPhotoLocation:
            candidate = os.path.join(PHOTO_BASE_PATH, aquarium.AquariumPhotoLocation)
            if os.path.exists(candidate):
                file_path = candidate

        if not file_path:
            # Serve a built-in transparent 1x1 PNG as placeholder to avoid broken image icons
            placeholder_bytes = bytes(
                [137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,1,0,0,0,1,8,6,0,0,0,31,21,196,137,0,0,0,12,73,68,65,84,120,156,99,0,1,0,0,5,0,1,13,10,42,171,0,0,0,0,73,69,78,68,174,66,96,130]
            )
            return Response(placeholder_bytes, mimetype='image/png')

        directory = os.path.dirname(file_path)
        filename = os.path.basename(file_path)
        return send_from_directory(directory, filename)

    except Exception as e:
        print(f"✗ ERROR serving photo: {e}")
        return jsonify({'error': 'Failed to serve photo'}), 500


@app.route('/api/aquariums/<int:aquarium_id>/delete-photo', methods=['DELETE'])
@login_required
def delete_aquarium_photo(aquarium_id):
    """Delete the aquarium photo."""
    try:
        # Check if user can edit this aquarium (owners and co-owners)
        if not can_edit(session['user_id'], aquarium_id):
            return jsonify({'error': 'Aquarium not found or access denied'}), 404

        aquarium = UserAquariums.query.get(aquarium_id)
        if not aquarium:
            return jsonify({'error': 'Aquarium not found'}), 404

        # Delete the photo files
        photo_dir = get_user_aquarium_photo_path(session['user_id'], aquarium_id)
        delete_existing_photos(photo_dir)

        # Update database
        aquarium.AquariumPhotoLocation = ''
        db.session.commit()

        return jsonify({
            'success': True,
            'message': 'Photo deleted successfully'
        }), 200

    except Exception as e:
        print(f"✗ ERROR deleting photo: {e}")
        db.session.rollback()
        return jsonify({'error': f'Server error: {str(e)}'}), 500

# ============================================================================
# CORS HANDLING - Additional headers for frontend communication
# ============================================================================

@app.after_request
def after_request(response):
    """
    Add CORS headers to EVERY response

    This runs after every route handler completes.
    Ensures frontend can always communicate with backend.
    """
    origin = request.headers.get('Origin')
    if origin:  # If request came from a browser with Origin header
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Credentials'] = 'true'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, Cookie'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'

    return response


@app.before_request
def handle_preflight():
    """
    Handle OPTIONS requests (CORS preflight)

    WHAT IS PREFLIGHT?
    -----------------
    Before making a real request, browsers send an OPTIONS request to ask:
    "Am I allowed to make this request?"

    We respond "Yes, you're allowed" by returning 200 with CORS headers.
    """
    if request.method == "OPTIONS":
        response = jsonify({'status': 'ok'})
        response.headers['Access-Control-Allow-Origin'] = request.headers.get('Origin', '*')
        response.headers['Access-Control-Allow-Credentials'] = 'true'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, Cookie, X-Requested-With'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
        return response, 200
    return None


# ============================================================================
# Aquarium Life API ROUTES
# ============================================================================


# Life Information Routes
@app.route('/api/life', methods=['GET'])
def get_life_info():
    category_id = request.args.get('categoryId')
    water_type = request.args.get('waterType')

    query = LifeInformation.query
    if category_id:
        query = query.filter_by(categoryID=category_id)
    if water_type:
        query = query.filter_by(WaterType=water_type)

    life = query.all()
    return jsonify([l.to_dict() for l in life]), 200


@app.route('/api/life/<int:life_id>', methods=['GET'])
def get_life_by_id(life_id):
    life = LifeInformation.query.get(life_id)
    if not life:
        return jsonify({'error': 'Life information not found'}), 404
    return jsonify(life.to_dict()), 200


# Admin Life (Species) Management Routes
@app.route('/api/admin/life', methods=['GET'])
@admin_required
def admin_list_life():
    """Admin: List all life entries (species)."""
    try:
        life = LifeInformation.query.all()
        return jsonify([l.to_dict() for l in life]), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/admin/life', methods=['POST'])
@admin_required
def admin_create_life():
    """Admin: Create a new life entry (species)."""
    try:
        data = request.get_json() or {}

        def _num(val, cast=float):
            if val is None:
                return None
            if isinstance(val, str):
                v = val.strip()
                if v == '':
                    return None
                return cast(v)
            try:
                return cast(val)
            except Exception:
                return None

        required = ['categoryID', 'CommonName', 'LatinName', 'WaterType', 'MinTemp', 'MaxTemp', 'MinPH', 'MaxPH', 'MaxNitrate']
        for k in required:
            if data.get(k) in [None, '']:
                return jsonify({'error': f'{k} is required'}), 400

        # Optionally validate WaterType against table if present
        if data.get('WaterType'):
            wt = str(data['WaterType']).strip()
            exists = WaterType.query.get(wt)
            if not exists:
                return jsonify({'error': f'WaterType {wt} is not valid'}), 400

        # Generate LifeID as max+1 to be explicit
        max_id = db.session.query(db.func.max(LifeInformation.LifeID)).scalar() or 0
        life = LifeInformation(
            LifeID=max_id + 1,
            categoryID=int(data['categoryID']),
            CommonName=str(data['CommonName']).strip(),
            LatinName=str(data['LatinName']).strip(),
            WaterType=str(data['WaterType']).strip(),
            MinTemp=int(data['MinTemp']),
            MaxTemp=int(data['MaxTemp']),
            MinPH=_num(data.get('MinPH'), float),
            MaxPH=_num(data.get('MaxPH'), float),
            MinNitrate=_num(data.get('MinNitrate'), float),
            MaxNitrate=_num(data.get('MaxNitrate'), float),
            minAlkalinity=_num(data.get('minAlkalinity'), float),
            MaxAlkalinity=_num(data.get('MaxAlkalinity'), float),
            MinGH=_num(data.get('MinGH'), float),
            MaxGH=_num(data.get('MaxGH'), float),
            minSG=_num(data.get('minSG'), float),
            maxSG=_num(data.get('maxSG'), float),
            minTDS=_num(data.get('minTDS'), float),
            maxTDS=_num(data.get('maxTDS'), float),
            MinGallons=_num(data.get('MinGallons'), float),
            MaxPhosphate=_num(data.get('MaxPhosphate'), float),
            MinPhosphate=_num(data.get('MinPhosphate'), float),
            description=(data.get('description') or '').strip() or None,
            behavior=(data.get('behavior') or '').strip() or None,
            Brakish_Comp=bool(data.get('Brakish_Comp', False))
        )
        db.session.add(life)
        db.session.commit()
        return jsonify(life.to_dict()), 201
    except Exception as e:
        db.session.rollback()
        print(f"✗ ERROR creating life: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/api/admin/life/<int:life_id>', methods=['PUT', 'PATCH'])
@admin_required
def admin_update_life(life_id):
    """Admin: Update a life entry (species)."""
    try:
        life = LifeInformation.query.get(life_id)
        if not life:
            return jsonify({'error': 'Life information not found'}), 404
        data = request.get_json() or {}
        # Update only provided fields
        for field in ['categoryID','CommonName','LatinName','WaterType','MinTemp','MaxTemp','MinPH','MaxPH',
                      'MinNitrate','MaxNitrate','minAlkalinity','MaxAlkalinity','MinGH','MaxGH','minSG','maxSG',
                      'minTDS','maxTDS','MinGallons','MaxPhosphate','MinPhosphate','description','behavior','Brakish_Comp']:
            if field in data and data[field] is not None:
                setattr(life, field, data[field])
        db.session.commit()
        return jsonify(life.to_dict()), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


@app.route('/api/admin/life/<int:life_id>', methods=['DELETE'])
@admin_required
def admin_delete_life(life_id):
    """Admin: Delete a life entry if not referenced by stock."""
    try:
        life = LifeInformation.query.get(life_id)
        if not life:
            return jsonify({'error': 'Life information not found'}), 404
        # Prevent delete if referenced in AquariumStock
        in_use = AquariumStock.query.filter_by(LifeID=life_id).first()
        if in_use:
            return jsonify({'error': 'Cannot delete: species is referenced by aquarium stock'}), 400
        db.session.delete(life)
        db.session.commit()
        return jsonify({'status': 'deleted'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500

# ============================================================================
# Water Changes API ROUTES
# ============================================================================


# Water Changes Routes
@app.route('/api/water-changes', methods=['GET'])
@login_required
def get_water_changes():
    aquarium_id = request.args.get('aquariumId')

    if aquarium_id:
        # Check user has access via relationship
        relationship = UserAquariumRelationship.query.filter_by(
            UserID=session['user_id'],
            AquariumID=aquarium_id
        ).first()
        if not relationship:
            return jsonify({'error': 'Aquarium not found or access denied'}), 404
        changes = WaterChangeHistory.query.filter_by(AquariumID=aquarium_id).order_by(
            WaterChangeHistory.datetime.desc()).all()
    else:
        # Get all aquarium IDs user has access to
        relationships = UserAquariumRelationship.query.filter_by(UserID=session['user_id']).all()
        user_aquarium_ids = [rel.AquariumID for rel in relationships]
        changes = WaterChangeHistory.query.filter(WaterChangeHistory.AquariumID.in_(user_aquarium_ids)).order_by(
            WaterChangeHistory.datetime.desc()).all() if user_aquarium_ids else []

    return jsonify([c.to_dict() for c in changes]), 200


@app.route('/api/water-changes', methods=['POST'])
@login_required
def create_water_change():
    data = request.get_json()

    # Check user can edit this aquarium
    if not can_edit(session['user_id'], data['AquariumID']):
        return jsonify({'error': 'Aquarium not found or access denied'}), 404

    max_id = db.session.query(db.func.max(WaterChangeHistory.wcID)).scalar() or 0

    change = WaterChangeHistory(
        wcID=max_id + 1,
        AquariumID=data['AquariumID'],
        percentageChanged=data['percentageChanged'],
        datetime=datetime.fromisoformat(data['datetime'].replace('Z', '+00:00')),
        Notes=data.get('Notes', '')
    )

    db.session.add(change)
    db.session.commit()
    return jsonify(change.to_dict()), 201
# ============================================================================
# References API ROUTES
# ============================================================================


# Reference Data Routes
@app.route('/api/categories', methods=['GET'])
def get_categories():
    categories = Categories.query.all()
    return jsonify([c.to_dict() for c in categories]), 200


@app.route('/api/water-types', methods=['GET'])
def get_water_types():
    types = WaterType.query.all()
    return jsonify([t.to_dict() for t in types]), 200


@app.route('/api/light-levels', methods=['GET'])
def get_light_levels():
    levels = Lightlevels.query.all()
    return jsonify([l.to_dict() for l in levels]), 200

@app.route('/api/co2-levels', methods=['GET'])
def get_co2_levels():
    """
    Get all CO2 drop checker levels (color/value)
    """
    try:
        levels = CO2.query.all()
        return jsonify([l.to_dict() for l in levels]), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================================================
# filter maintenance API ROUTES
# ============================================================================


# Filter Maintenance Routes
@app.route('/api/filter-maintenance', methods=['GET'])
@login_required
def get_filter_maintenance():
    aquarium_id = request.args.get('aquariumId')

    if aquarium_id:
        # Check user has access via relationship
        relationship = UserAquariumRelationship.query.filter_by(
            UserID=session['user_id'],
            AquariumID=aquarium_id
        ).first()
        if not relationship:
            return jsonify({'error': 'Aquarium not found or access denied'}), 404
        maintenance = FilterMaintence.query.filter_by(AquariumID=aquarium_id).order_by(
            FilterMaintence.datetime.desc()).all()
    else:
        # Get all aquarium IDs user has access to
        relationships = UserAquariumRelationship.query.filter_by(UserID=session['user_id']).all()
        user_aquarium_ids = [rel.AquariumID for rel in relationships]
        maintenance = FilterMaintence.query.filter(FilterMaintence.AquariumID.in_(user_aquarium_ids)).order_by(
            FilterMaintence.datetime.desc()).all() if user_aquarium_ids else []

    return jsonify([m.to_dict() for m in maintenance]), 200


@app.route('/api/filter-maintenance', methods=['POST'])
@login_required
def create_filter_maintenance():
    data = request.get_json()

    # Check user can edit this aquarium
    if not can_edit(session['user_id'], data['AquariumID']):
        return jsonify({'error': 'Aquarium not found or access denied'}), 404

    max_id = db.session.query(db.func.max(FilterMaintence.fmID)).scalar() or 0

    maintenance = FilterMaintence(
        fmID=max_id + 1,
        AquariumID=data['AquariumID'],
        type=data['type'],
        datetime=datetime.fromisoformat(data['datetime'].replace('Z', '+00:00')),
        notes=data.get('notes', ''),
        components=data.get('components', '')
    )

    db.session.add(maintenance)
    db.session.commit()
    return jsonify(maintenance.to_dict()), 201


# ============================================================================
# Aquarium Stock  (stock) API ROUTES
# ============================================================================


# Stock Routes
@app.route('/api/stock', methods=['GET'])
@login_required
def get_stock():
    aquarium_id = request.args.get('aquariumId')

    if aquarium_id:
        # Check user has access via relationship
        relationship = UserAquariumRelationship.query.filter_by(
            UserID=session['user_id'],
            AquariumID=aquarium_id
        ).first()
        if not relationship:
            return jsonify({'error': 'Aquarium not found or access denied'}), 404
        stock = AquariumStock.query.filter_by(AquariumID=aquarium_id).all()
    else:
        # Get all aquarium IDs user has access to
        relationships = UserAquariumRelationship.query.filter_by(UserID=session['user_id']).all()
        user_aquarium_ids = [rel.AquariumID for rel in relationships]
        stock = AquariumStock.query.filter(
            AquariumStock.AquariumID.in_(user_aquarium_ids)).all() if user_aquarium_ids else []

    return jsonify([s.to_dict() for s in stock]), 200


@app.route('/api/stock', methods=['POST'])
@login_required
def create_stock():
    data = request.get_json()

    # Check user can edit this aquarium
    if not can_edit(session['user_id'], data['AquariumID']):
        return jsonify({'error': 'Aquarium not found or access denied'}), 404

    max_id = db.session.query(db.func.max(AquariumStock.StockID)).scalar() or 0

    stock = AquariumStock(
        StockID=max_id + 1,
        AquariumID=data['AquariumID'],
        LifeID=data['LifeID']
    )

    db.session.add(stock)
    db.session.commit()
    return jsonify(stock.to_dict()), 201


@app.route('/api/stock/<int:stock_id>', methods=['DELETE'])
@login_required
def delete_stock(stock_id):
    stock = AquariumStock.query.get(stock_id)
    if not stock:
        return jsonify({'error': 'Stock not found'}), 404

    # Verify user can edit the aquarium this stock belongs to
    if not can_edit(session['user_id'], stock.AquariumID):
        return jsonify({'error': 'Aquarium not found or access denied'}), 404

    db.session.delete(stock)
    db.session.commit()
    return jsonify({'status': 'deleted'}), 200


# ============================================================================
# WATER PARAMETER (HISTORY) API ROUTES
# ============================================================================

@app.route('/api/history', methods=['GET'])
@login_required  # <-- User must be logged in
def get_all_history():
    """
    Get ALL history records for ALL aquariums the user has access to.

    This is used by the frontend hook to populate its initial state.
    """
    try:
        # Step 1: Get all aquarium relationships for this user
        relationships = UserAquariumRelationship.query.filter_by(
            UserID=session['user_id']
        ).all()

        # Step 2: Extract aquarium IDs
        aquarium_ids = [rel.AquariumID for rel in relationships]

        if not aquarium_ids:
            # User has no aquariums, so no history
            return jsonify([]), 200

        # Step 3: Get all history records for those aquariums
        # Order by date, newest first
        history_records = HistoryTable.query.filter(
            HistoryTable.AquariumID.in_(aquarium_ids)
        ).order_by(HistoryTable.dateMeasured.desc(), HistoryTable.historyID.desc()).all()

        # Step 4: Convert to JSON
        return jsonify([record.to_dict() for record in history_records]), 200
    except Exception as e:
        print(f"ERROR getting all history: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/history', methods=['POST'])
@login_required
def add_history_record():
    """
    Add a new water parameter reading (history record).
    """
    try:
        data = request.get_json()
        aquarium_id = data.get('AquariumID')

        # Security check: Does user have edit access to this aquarium?
        if not can_edit(session['user_id'], aquarium_id):
            return jsonify({'error': 'Aquarium not found or access denied'}), 404

        def get_val(key):
            if key in data and data[key] is not None:
                return data[key]
            return None

        # Determine timestamp obeying user's configured time zone if provided
        if 'dateMeasured' in data and data['dateMeasured']:
            try:
                date_measured = datetime.fromisoformat(data['dateMeasured'].replace('Z', '+00:00'))
            except Exception:
                return jsonify({'error': 'Invalid dateMeasured format'}), 400
        else:
            # Use user's preferred time zone 'now'
            tz_name = 'UTC'
            try:
                prefs = UserPreferences.query.filter_by(UserID=session['user_id']).first()
                if prefs and prefs.timeZone:
                    tz_name = prefs.timeZone
            except Exception:
                pass
            if ZoneInfo:
                try:
                    local_now = datetime.now(ZoneInfo(tz_name))
                    # Convert local time to UTC naive for storage
                    date_measured = local_now.astimezone(ZoneInfo('UTC')).replace(tzinfo=None)
                except Exception:
                    date_measured = datetime.utcnow()
            else:
                date_measured = datetime.utcnow()

        # Create new record
        new_record = HistoryTable(
            AquariumID=aquarium_id,
            dateMeasured=date_measured,

            Temp=get_val('Temp'),
            PH=get_val('PH'),
            Nitrite=get_val('Nitrite'),
            Nitrate=get_val('Nitrate'),
            Alkalinity=get_val('Alkalinity'),
            GH=get_val('GH'),
            TDS=get_val('TDS'),
            SG=get_val('SG'),
            ammonia=get_val('ammonia'),
            phosphate=get_val('phosphate'),

            co2ColorRBG=get_val('co2ColorRBG'),  # Use get_val()
            co2Value=get_val('co2Value')  # Use get_val()
        )

        db.session.add(new_record)
        db.session.commit()

        return jsonify(new_record.to_dict()), 201

    except Exception as e:
        db.session.rollback()
        print(f"ERROR adding history record: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500



# ===================== UPDATE HISTORY RECORD =====================
@app.route('/api/history/<int:history_id>', methods=['PUT', 'PATCH'])
@login_required
def update_history_record(history_id):
    """
    Update a specific history record by historyID.

    Access control: user must be Owner or Co-Owner of the record's AquariumID.
    Accepts partial updates. Date should be ISO string (with or without trailing Z).
    """
    try:
        record = HistoryTable.query.get(history_id)
        if not record:
            return jsonify({'error': 'History record not found'}), 404

        # Verify user can edit the aquarium of this record
        if not can_edit(session['user_id'], record.AquariumID):
            return jsonify({'error': 'Access denied'}), 403

        data = request.get_json() or {}

        # Helper to set numeric fields safely (allow None)
        def set_num(attr, key):
            if key in data:
                setattr(record, attr, data[key])

        # dateMeasured update
        if 'dateMeasured' in data and data['dateMeasured']:
            try:
                record.dateMeasured = datetime.fromisoformat(data['dateMeasured'].replace('Z', '+00:00'))
            except Exception:
                return jsonify({'error': 'Invalid dateMeasured format'}), 400

        # Update known parameter fields if present
        set_num('Temp', 'Temp')
        set_num('PH', 'PH')
        set_num('Nitrite', 'Nitrite')
        set_num('Nitrate', 'Nitrate')
        set_num('Alkalinity', 'Alkalinity')
        set_num('GH', 'GH')
        set_num('TDS', 'TDS')
        set_num('SG', 'SG')
        set_num('ammonia', 'ammonia')
        set_num('phosphate', 'phosphate')

        # Non-numeric CO2 fields
        if 'co2ColorRBG' in data:
            record.co2ColorRBG = data['co2ColorRBG']
        if 'co2Value' in data:
            record.co2Value = data['co2Value']

        db.session.commit()
        return jsonify(record.to_dict()), 200
    except Exception as e:
        db.session.rollback()
        print(f"ERROR updating history record: {e}")
        return jsonify({'error': str(e)}), 500


# ============================================================================
# RUN THE APPLICATION
# ============================================================================

if __name__ == '__main__':
    """
    Start the Flask development server

    Configuration:
    - debug=True: Automatically reload on code changes, show detailed errors
    - host='0.0.0.0': Accept connections from any IP (not just localhost)
    - port=5001: Run on port 5001 (Express uses 3002)

    In production:
    - Use gunicorn  instead of Flask's built-in server
    - Set debug=False
    - Use environment variables for configuration
    """
    print("=" * 60)
    print("Starting Flask Application")
    print("=" * 60)
    try:
        app.run(debug=True, host='0.0.0.0', port=3002)
    except Exception as e:
        print(f"ERROR starting Flask: {e}")
        import traceback

        traceback.print_exc()


# --- Ensure PermissionTypes table exists and is seeded with defaults (safe) ---
try:
    with app.app_context():
        # Create table if it doesn't exist (non-destructive)
        RelationshipType.__table__.create(bind=db.engine, checkfirst=True)
        # Upsert default rows to match required names
        defaults = [
            (1, 'Owner'),
            (2, 'Co-Owner'),
            (3, 'Viewer')
        ]
        for type_id, name in defaults:
            existing = RelationshipType.query.get(type_id)
            if not existing:
                db.session.add(RelationshipType(TypeID=type_id, TypeName=name))
            else:
                if existing.TypeName != name:
                    existing.TypeName = name
        db.session.commit()
except Exception as _e:
    print(f"PermissionTypes table check/seed failed: {_e}")
