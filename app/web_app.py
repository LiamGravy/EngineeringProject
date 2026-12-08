from flask import Flask, render_template, request, redirect, url_for, session, make_response
import database, logs, MFA, credential_registry
from werkzeug.middleware.proxy_fix import ProxyFix
import datetime, time, os, secrets, re, base64
from dotenv import load_dotenv
load_dotenv()

# Intialise the Flask app
app = Flask(__name__)

# Forwards the IP from NGINX to the app so we can log the ips
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

#Create secret key for sessions in flask 
app.secret_key = os.getenv("FLASK_SECRET_KEY")
app.config.update(
    #Apparently the "__Host-Session" makes it more secure as it requires a cookie to have these exact settings
    SESSION_COOKIE_NAME = "__Host-Session",
    #Sets the 'Secure' flag to True, this means the cookie will only be sent over HTTPS for "Man in the middle protection"
    SESSION_COOKIE_SECURE=True,
    #Sets the 'HttpOnly' flag to True, this means the cookie cannot be accessed by javascript for "Cross Site Scripting protection" 
    SESSION_COOKIE_HTTPONLY=True,
    #Sets the 'Same Site' flag to Strict this means the cookie will only work if sent from the local host for "Cross Site Request Forgery protection"
    SESSION_COOKIE_SAMESITE='Strict',
    #Sets the maximum request size to prevent DDOS attacks (16kb max)
    MAX_CONTENT_LENGTH = 16 * 1024
) 

@app.route('/')
def index():
    return redirect(url_for('login_page'))

#When the users presses the submit button on the login page it routes here
@app.route('/login', methods = ['POST', 'GET'])
# Get User and Pass -> Check if account locked  -> Check if user exists -> Check if password correct -> if correct move to 2fa -> if not add to wrong attempts -> if attemps is 3 lock account and redirect to login page with error. 
def login_page(): 
    logs.logging.info("Login page accessed")
    #Get the data from the form
    if request.method == 'POST': 
        username = request.form['username']
        password = request.form['password']
        #Check if username exists in the database
        if database.check_user(username) == False:
            logs.logging.warning(f"User {username[:64]!r} attempted to log in but does not exist")
            return render_template('login.html', error="Invalid username or password. Please try again.")

        #Check if the account is locked
        if database.is_account_locked(username):
            logs.logging.warning(f"User {username[:64]!r} attempted to log in but account is locked")
            return render_template('login.html', error="Account is locked due to too many failed attempts.")

        #Check if the login is correct, if not adds to failed attempts and locks after 3
        if database.verify_login(username, password) == False:

            database.store_failed_attempts(username)
            if (database.is_account_locked(username)):
                logs.logging.warning(f"User {username} account locked due to too many attempts")
                return render_template('login.html', error="Account is locked due to too many failed attempts.")
                
            else:
                logs.logging.warning(f"User {username} failed to log in, attempt {database.get_failed_attempts(username)}")
                return render_template('login.html', error="Invalid username or password. Please try again.")

        #If the login is successful, store the username as pending until they do 2fa
        logs.logging.info(f"User {username} logged in successfully")
        session.clear()
        session['pending_user'] = username

        #Debug button code uncomment for 2fa setup
        # if request.form.get('debug'):
        #     key, qr_image = MFA.create_totp(username)
        #     logs.logging.warning("Setting up authenticator")
        #     return render_template('qr_setup.html', qr_image=qr_image, key=key)
        return redirect(url_for('two_factor_auth'))
    
    #Renders the login page 
    else:
        return render_template('login.html')

#If the user logs in they redirect to a 2fa page
@app.route('/2fa', methods=['POST', 'GET'])
def two_factor_auth():
    #Check if the user has passed 1FA
    if 'pending_user' not in session:
        return redirect(url_for('login_page'))

    username = session['pending_user']

    #If the user presses the submit button it checks the 2fa code 
    if request.method == 'POST':
        enteredOTP = request.form.get('otp_code')
        method = request.form.get('method')

        # Check the lock BEFORE checking the code
        if database.is_account_locked(username):
            session.clear()
            return redirect(url_for('login_page'))

        if enteredOTP and MFA.verify_totp(username, enteredOTP, method):
            database.reset_failed_attempts(username)
            session.pop("pending_user")
            session['admin'] = username
            session["authenticated_at"] = time.time()
           
            #Store session ID so we can revoke access
            session_id = base64.b64encode(database.generate_FIPS_random(32)).decode().rstrip("=")
            database.store_session_id(username, session_id)
            session['session_id'] = session_id
            return redirect(url_for('tracker_page'))

        database.store_failed_attempts(username)
        if database.is_account_locked(username):
            logs.logging.warning(f"User {username} account locked due to too many attempts")
            session.clear()
            return redirect(url_for('login_page'))

        return render_template('2fa.html', method=method, error="Invalid code. Please try again.")
    
    #No method picked yet show the choice page
    method = request.args.get("method")
    if method not in ("authenticator", "email"):
        method = None

    return render_template('2fa.html', method = method, sent = request.args.get('sent'), send_failed = request.args.get('send_failed'))

@app.route('/2fa/send_email', methods=["POST"])
def send_email_code():
    if "pending_user" not in session :
        return redirect(url_for('login_page'))
    
    if database.is_account_locked(session["pending_user"]):
        session.clear()
        return redirect(url_for('login_page'))
        
    if MFA.email_2fa(session["pending_user"]):
        return redirect(url_for('two_factor_auth', method="email", sent=True))
    return redirect(url_for('two_factor_auth', method="email", send_failed=True))

#Before Request is a flask thing that runs before every request
@app.before_request
#Checks if the admin has been logged in for more than 5 minutes, forces them to log in again
def check_session_timeout():
    if 'admin' in session:
        username = session['admin']
        session_id = session.get('session_id')

        if session_id != database.get_session_id(username) or  session_id == None:
            session.clear()
            return redirect(url_for('login_page'))
        
        if session.get("authenticated_at") == 0 or time.time() - session.get("authenticated_at", 0) > 300: 
            logs.logging.info(f"User {session['admin']} session timed out")
            database.store_session_id(username, None)
            session.clear()
            return redirect(url_for('login_page'))

#If the login and 2fa worked, it redirects here and shows the tracker page
@app.route('/tracker')
def tracker_page():
    #Checks if user is logged in if not kicks em back to login
    logs.logging.info("Tracker page accessed")
    if 'admin' not in session:
        return redirect(url_for('login_page'))

    return render_template('tracker.html', username=session['admin'], registry=credential_registry.get_sorted_credentials(), revoked=credential_registry.get_sorted_credentials("revoked"))

#Shows a new credential value once on its own page
def show_secret_once(name, secret, action):
    #no-store tells the browser not to save a copy of the page
    response = make_response(render_template('reveal.html', username=session['admin'], name=name, secret=secret, action=action))
    response.headers["Cache-Control"] = "no-store"
    #Logs that the value was shown, never the value itself
    logs.logging.info(f"New value for credential {name!r} shown to {session['admin']!r}")
    return response

#Rotates a credential 
@app.route('/rotate/<name>', methods=['POST'])
def rotate(name):
    if 'admin' not in session:
        return redirect(url_for('login_page'))

    secret = credential_registry.rotate_credential(name, session['admin'])
    if not secret:
        return "Unknown credential.", 404
    return show_secret_once(name, secret, "rotated")

#Revokes a credential
@app.route('/revoke/<name>', methods=['POST'])
def revoke(name):
    if 'admin' not in session:
        return redirect(url_for('login_page'))

    if not credential_registry.revoke_credential(name, session['admin']):
        return "Unknown credential.", 404
    return redirect(url_for('tracker_page'))

#Page for making a new credential
@app.route('/create', methods=['GET', 'POST'])
def create_credential():
    #Wont let you access the page unless you are logged in as admin
    if 'admin' not in session:
        return redirect(url_for('login_page'))

    if request.method == 'POST':
        #Uses .get so a missing field is rejected with an error message instead of Flask's generic "Bad Request" page
        name = request.form.get('name', '').strip()
        expires = request.form.get('expires', '').strip()

        #Re-renders the form with an error so the user can fix it and try again
        def reject(log_message, error):
            logs.logging.warning(log_message)
            return render_template('create.html', username=session['admin'], error=error, name=name[:64], expires=expires[:10]), 400

        #Checks all required fields were sent
        if not name or not expires:
            return reject(f"User {session['admin']!r} submitted create credential form with missing fields",
                          "Please enter both a credential name and an expiration date.")

        #Checks if the name is valid
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
            return reject(f"Attempted to create credential {name[:64]!r} with invalid name format",
                          "Invalid credential name. Must be 1-64 characters long and can only contain letters, numbers, dots, underscores, and hyphens.")

        #Checks the date is in the right format and turns it into a date object
        try:
            expires_date = datetime.datetime.strptime(expires, '%Y-%m-%d').date()
        except ValueError:
            return reject(f"Attempted to create credential {name[:64]!r} with invalid expiration date format {expires[:64]!r}",
                          "Invalid date format. Please use YYYY-MM-DD.")

        #Checks the date is in the future
        if expires_date <= datetime.date.today():
            return reject(f"Attempted to create credential {name[:64]!r} with past expiration date {expires_date}",
                          "Expiration date must be in the future.")
        elif expires_date > datetime.date.today() + datetime.timedelta(days=365):
            return reject(f"Attempted to create credential {name[:64]!r} with expiration date {expires_date} more than 1 year in the future",
                          "Expiration date cannot be more than 1 year in the future.")

        #Fails if the name is already taken (credential_registry logs this one itself)
        secret = credential_registry.create_credential(name, expires_date, session['admin'])
        if not secret:
            return render_template('create.html', username=session['admin'], error="Credential name already exists.", name=name, expires=expires), 400
        return show_secret_once(name, secret, "created")

    return render_template('create.html', username=session['admin'])


@app.route('/logout')
def logout():
    #Logs the user out of the session, stores the session id and clears it to prevent hijacking
    if 'admin' in session:
        database.store_session_id(session['admin'], None)
        
    session.clear()
    return redirect(url_for('login_page'))

if __name__ == '__main__':
    app.run(host = '0.0.0.0')