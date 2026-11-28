import couchdb, time, logs, os
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
load_dotenv() 

#Set up CouchDB server
max_retries = 5
for i in range(max_retries):
    #Try to connect to the server, if it doesnt connect wait 5 seconds
    try:
        couch = couchdb.Server(f"https://{os.getenv('COUCHDB_USER')}:{os.getenv('COUCHDB_PASSWORD')}@couchdb:{os.getenv('COUCHDB_PORT')}/")
        
        for sys_db in ["_users", "_replicator"]:
            if sys_db not in couch:
                couch.create(sys_db)
        
        DatabaseName = "users"
        if DatabaseName not in couch:
            db = couch.create(DatabaseName)
        else:
            db = couch[DatabaseName]
        break
    
    
    except Exception as error:
        if i < max_retries - 1:
            time.sleep(5)
        else:
            raise error


def create_user(username, password, email):
    #Checks if the user exists, if not, hash password and store it
    if username not in db:
        if len(password) <= 15:
            logs.logging.warning(f"Account Creation Failed: Password for user {username} is too short")
        else:
            db[username] = {
                'password' : generate_password_hash(password),
                'email' : email,
                'totp_key' : None,
                'email_code' : None,
                'email_expiry' : 0,
                'email_sent_time' : 0,
                'account_login_time' : 0,
                'failed_attempts' : 0,
                'locked_time' : 0,
                'session_id' : None
        }
        print(f"User {username} created with password hash: {db[username]['password']}")
    else:
        print(f"User {username} already exists.")


def verify_login(username, password):
    if username in db:
        #Gets the stored password hash for the username
        stored_password_hash = db[username]['password']

        #Compares the password with the stored password hash
        if check_password_hash(stored_password_hash, password):
            print(f"Login successful for user {username}.")
            return True
        else:
            print(f"Incorrect password for user {username}.")
            return False
    else:
        print(f"User {username} does not exist.")
        return False

#Creates admin account
create_user(os.getenv("ADMIN_USER"), os.getenv("ADMIN_PASSWORD"), os.getenv("ADMIN_EMAIL"))

def check_user(username):
    if username in db:
        return True
    return False

def get_totp_key(username):
    #Retrieves the TOTP key for a user from database
    if username in db:
        user_doc = db[username]
        return user_doc.get('totp_key')
    return None

def store_totp_key(username, key):
    #Stores the TOTP key in the database
    user_doc = db[username]
    user_doc['totp_key'] = key
    db.save(user_doc)

def get_user_email(username):
    #Retrieves the email address for a user from database
    if username in db:
        user_doc = db[username]
        return user_doc.get('email')
    return None

def store_email_code(username, code_hash, expiry):
    #Stores the email code hash and expiry time in the database
    user_doc = db[username]
    user_doc['email_code'] = code_hash
    user_doc['email_expiry'] = expiry
    db.save(user_doc)

def get_email_code(username):
    #Retrieves the email code hash for a user from database
    if username in db:
        user_doc = db[username]
        return user_doc.get('email_code')
    return None

def set_email_sent_time(username, sent_time):
    #Stores the time the email was sent in the database
    user_doc = db[username]
    user_doc['email_sent_time'] = sent_time
    db.save(user_doc)

def get_email_sent_time(username):
    #Retrieves the time the email was sent for a user from database
    if username in db:
        user_doc = db[username]
        return user_doc.get('email_sent_time', 0)
    return 0

def get_email_expiry(username):
    #Retrieves the email expiry time for a user from database
    if username in db:
        user_doc = db[username]
        return user_doc.get('email_expiry')
    return None

def clear_email_code(username):
    #Clears the email code and expiry time for a user in the database
    user_doc = db[username]
    user_doc['email_code'] = None
    user_doc['email_expiry'] = 0
    db.save(user_doc)

def store_account_login_time(username, login_time):
    #Stores the account login time in the database
    user_doc = db[username]
    user_doc['account_login_time'] = login_time
    db.save(user_doc)

def get_account_login_time(username):
    #Retrieves the account login time for a user from database
    if username in db:
        user_doc = db[username]
        return user_doc.get('account_login_time')
    return None

def is_account_locked(username):
    if username in db:
        user_doc = db[username]
        failed_attempts = user_doc.get('failed_attempts', 0)
        locked_time = user_doc.get('locked_time', 0)

        if failed_attempts < 3:
            return False
        elif locked_time == 0:
            user_doc['locked_time'] = time.time() + 900
            db.save(user_doc)
            return True
        elif time.time() < locked_time:
            user_doc['locked_time'] = time.time() + 900
            db.save(user_doc)
            return True
        else:
            user_doc['failed_attempts'] = 0
            user_doc['locked_time'] = 0
            db.save(user_doc)
            return False
    else:
        return False

def get_failed_attempts(username):
    #Retrieves the number of failed login attempts for a user from the database
    if username in db:
        user_doc = db[username]
        return user_doc.get('failed_attempts', 0)
    return 0

def store_failed_attempts(username):
    #Stores the number of failed login attempts in the database
    user_doc = db[username]
    user_doc['failed_attempts'] = 1 + get_failed_attempts(username)
    db.save(user_doc)

def reset_failed_attempts(username):
    #Resets the number of failed login attempts in the database
    user_doc = db[username]
    user_doc['failed_attempts'] = 0
    db.save(user_doc)

def store_session_id(username, session_id):
    #Stores the session ID in the database
    user_doc = db[username]
    user_doc['session_id'] = session_id
    db.save(user_doc)

def get_session_id(username):
    #Retrieves the session ID for a user from the database
    if username in db:
        user_doc = db[username]
        return user_doc.get('session_id')
    return None