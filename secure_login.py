import os
import sqlite3
from flask import Flask, render_template_string, request, redirect, url_for, session, flash
from flask_bcrypt import Bcrypt

app = Flask(__name__)
# Generate a secret key dynamically to secure our session cookies
app.secret_key = os.urandom(24)
bcrypt = Bcrypt(app)

DATABASE = 'secure_users.db'

def get_db_connection():
    """Establishes a safe connection to the SQLite database."""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row  # Allows us to access columns by name
    return conn

def init_db():
    """Initializes the database table securely if it doesn't exist yet."""
    with get_db_connection() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        ''')
        conn.commit()

# Initialize the database immediately when starting the app
init_db()

# --- HTML TEMPLATES (Kept in-line for simple copy-pasting) ---
BASE_LAYOUT = """
<!DOCTYPE html>
<html>
<head>
    <title>Secure Login System</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #f4f4f9; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .card { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); width: 320px; }
        h2 { margin-top: 0; color: #333; }
        input[type="text"], input[type="password"] { width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #007BFF; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 16px; }
        button:hover { background: #0056b3; }
        .flash { color: #d9534f; background: #f2dede; padding: 10px; border-radius: 4px; margin-bottom: 15px; font-size: 14px; }
        .success { color: #3c763d; background: #dff0d8; }
        a { color: #007BFF; text-decoration: none; font-size: 14px; }
    </style>
</head>
<body>
    <div class="card">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="flash {{ category }}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        {% block content %}{% endblock %}
    </div>
</body>
</html>
"""

LOGIN_HTML = BASE_LAYOUT.replace("{% block content %}{% endblock %}", """
    <h2>Login</h2>
    <form method="POST" action="/login">
        <label>Username</label>
        <input type="text" name="username" required autocomplete="off">
        <label>Password</label>
        <input type="password" name="password" required>
        <button type="submit">Sign In</button>
    </form>
    <p style="margin-top:15px; text-align:center;"><a href="/register">Create an account</a></p>
""")

REGISTER_HTML = BASE_LAYOUT.replace("{% block content %}{% endblock %}", """
    <h2>Register</h2>
    <form method="POST" action="/register">
        <label>Choose Username</label>
        <input type="text" name="username" required autocomplete="off">
        <label>Choose Password</label>
        <input type="password" name="password" required>
        <button type="submit" style="background: #28a745;">Register</button>
    </form>
    <p style="margin-top:15px; text-align:center;"><a href="/login">Back to Login</a></p>
""")

DASHBOARD_HTML = BASE_LAYOUT.replace("{% block content %}{% endblock %}", """
    <h2>Welcome!</h2>
    <p>Hello, <strong>{{ username }}</strong>. You have successfully logged in via a secure session.</p>
    <hr style="border: 0; border-top: 1px solid #eee; margin: 20px 0;">
    <a href="/logout"><button style="background: #6c757d;">Logout</button></a>
""")

# --- WEB APP ROUTES ---

@app.route('/')
def home():
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        # 1. Basic Input Validation
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if len(username) < 4 or len(password) < 6:
            flash('Username must be 4+ chars; Password must be 6+ chars.', 'error')
            return render_template_string(REGISTER_HTML)

        # 2. Hashing the Password safely via bcrypt
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        # 3. SQL Injection Prevention using Parameterized Queries (?, ?)
        try:
            with get_db_connection() as conn:
                conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, hashed_password))
                conn.commit()
            flash('Account created successfully! Please log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username already exists. Try another one.', 'error')

    return render_template_string(REGISTER_HTML)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        # Parameterized Query prevents malicious data input from altering the SQL statement structure
        with get_db_connection() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        # Check user existence and securely verify bcrypt hash context match
        if user and bcrypt.check_password_hash(user['password_hash'], password):
            # 4. Secure Session Management
            session['user'] = user['username']
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'error')

    return render_template_string(LOGIN_HTML)

@app.route('/dashboard')
def dashboard():
    # Make sure unauthenticated users cannot bypass and view this page directly
    if 'user' not in session:
        flash('Please login to access the dashboard.', 'error')
        return redirect(url_for('login'))
    return render_template_string(DASHBOARD_HTML, username=session['user'])

@app.route('/logout')
def logout():
    # Clear the secure browser session entirely
    session.pop('user', None)
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    # Run server locally on http://127.0.0.1:5000/
    app.run(debug=True)