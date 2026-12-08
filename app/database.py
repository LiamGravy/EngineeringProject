import couchdb3, httpx, re, time, logs, os, ssl, json, base64, hashlib, hmac
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
load_dotenv() 

#Tells couchdb to use the internal CA cert for SSL 
ssl_context = ssl.create_default_context(cafile="/usr/local/share/ca-certificates/internal-ca.crt")

#gets the database encryption key
ENCRYPTION_KEY = base64.b64decode(os.getenv("DATABASE_ENCRYPTION_KEY"))
aes = AESGCM(ENCRYPTION_KEY)

#Gets the username hashing key cuz we need to hide the username in the db
USERNAME_KEY = bytes.fromhex(os.getenv("USERNAME_HASHING_KEY"))

#Set up CouchDB server
max_retries = 5
for i in range(max_retries):
    #Try to connect to the server, if it doesnt connect wait 5 seconds
    try:
        #Set up for CouchDB3 note this is completely different from couchdb which we used orignally 
        session = httpx.Client(
            verify=ssl_context,
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            trust_env=False
        )
        couch = couchdb3.Server(
            f"https://couchdb:{os.getenv('COUCHDB_PORT')}",
            user=os.getenv("COUCHDB_USER2"),
            password=os.getenv("COUCHDB_PASSWORD2"),
            auth_method="basic",
            timeout=10,
            session=session
        )


        db = couch.get("users", check=True)
        break

    except Exception:
        if i < max_retries - 1:
            time.sleep(5)
        else:
            raise


def hash_username(username):
    #Hashes the username using HMAC with SHA-256 and the USERNAME_KEY so we can hide the username
    return hmac.new(USERNAME_KEY, username.encode(), hashlib.sha256).hexdigest()

def create_user(username, password, email):
    #Checks if the user exists, if not, hash password and store it
    if hash_username(username) not in db:
        if len(password) <= 15:
            logs.logging.warning(f"Account Creation Failed: Password for user {username} is too short")
        else:
            # Create base user dictionary to hold all the user data
            save_user({
                '_id' : hash_username(username), #Hashes the username so it is not stored in plain text in the database
                'username' : username,
                #Using pbkdf2:sha256 with salt of 22 to meet SP 800-132 for FIPS
                'password' : generate_password_hash(password, method = 'pbkdf2:sha256:600000', salt_length = 22),
                'email' : email,
                'totp_key' : None,
                'email_code' : None,
                'email_expiry' : 0,
                'email_sent_time' : 0,
                'account_login_time' : 0,
                'failed_attempts' : 0,
                'locked_time' : 0,
                'session_id' : None
            })
            logs.logging.info(f"Account Created: User {username!r} created")
    else:
        logs.logging.warning(f"Account Creation Failed: User {username!r} already exists.")


def save_user(user_doc):
    #Encrypts everything in the user dictionary except the id
    id = user_doc['_id']
    #Creates a dicitonary of all the user data (well except the id)
    data = {}
    for key, value in user_doc.items():
        if key != '_id' and key != "_rev":
            data[key] = value

    #Uses random nonce so the encryption changes every time
    nonce = generate_FIPS_random(12)
    #Encrypts the data with AES-GCM
    encrypted_data = aes.encrypt(nonce, json.dumps(data).encode(), id.encode())

    #Stores the now encrypted data
    store_data = {}
    store_data['_id'] = id
    store_data['data'] = base64.b64encode(nonce + encrypted_data).decode()

    #_rev is the current revision, check it to avoid conflicts with other writes
    if '_rev' in user_doc:
        store_data['_rev'] = user_doc['_rev']

    db.save(store_data)

def load_user(username):
    #Loads the userdata  from database, decrypts it and returns it as a dictionary
    user_id = hash_username(username)
    
    stored = db[user_id]
    raw = base64.b64decode(stored["data"])
    user_doc = json.loads(aes.decrypt(raw[:12], raw[12:], user_id.encode()))

    user_doc["_id"] = user_id
    user_doc["_rev"] = stored["_rev"]
    return user_doc

def generate_FIPS_random(length):
    return ssl.RAND_bytes(length)

def verify_login(username, password):
    if hash_username(username) in db:
        #Gets the stored password hash for the username
        stored_password_hash = load_user(username)['password']

        #Compares the password with the stored password hash
        if check_password_hash(stored_password_hash, password):
            logs.logging.info(f"Login successful for user {username}.")
            return True
        else:
            logs.logging.warning(f"Incorrect password for user {username}.")
            return False
    else:
        logs.logging.error(f"User {username} does not exist.")
        return False

#Creates admin account
create_user(os.getenv("ADMIN_USER"), os.getenv("ADMIN_PASSWORD"), os.getenv("ADMIN_EMAIL"))

def check_user(username):
    #Checks if the username is in a valid format and exists in the database (we need regex because an incorrect format would crash the hash function)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", username):
        return False
    return hash_username(username) in db

def get_totp_key(username):
    #Retrieves the TOTP key for a user from database
    if hash_username(username) in db:
        user_doc = load_user(username)
        return user_doc.get('totp_key')
    return None

def store_totp_key(username, key):
    #Stores the TOTP key in the database
    user_doc = load_user(username)
    user_doc['totp_key'] = key
    save_user(user_doc)

def get_user_email(username):
    #Retrieves the email address for a user from database
    if hash_username(username) in db:
        user_doc = load_user(username)
        return user_doc.get('email')
    return None

def store_email_code(username, code_hash, expiry):
    #Stores the email code hash and expiry time in the database
    user_doc = load_user(username)
    user_doc['email_code'] = code_hash
    user_doc['email_expiry'] = expiry
    save_user(user_doc)

def get_email_code(username):
    #Retrieves the email code hash for a user from database
    if hash_username(username) in db:
        user_doc = load_user(username)
        return user_doc.get('email_code')
    return None

def set_email_sent_time(username, sent_time):
    #Stores the time the email was sent in the database
    user_doc = load_user(username)
    user_doc['email_sent_time'] = sent_time
    save_user(user_doc)

def get_email_sent_time(username):
    #Retrieves the time the email was sent for a user from database
    if hash_username(username) in db:
        user_doc = load_user(username)
        return user_doc.get('email_sent_time', 0)
    return 0

def get_email_expiry(username):
    #Retrieves the email expiry time for a user from database
    if hash_username(username) in db:
        user_doc = load_user(username)
        return user_doc.get('email_expiry')
    return None

def clear_email_code(username):
    #Clears the email code and expiry time for a user in the database
    user_doc = load_user(username)
    user_doc['email_code'] = None
    user_doc['email_expiry'] = 0
    save_user(user_doc)

def store_account_login_time(username, login_time):
    #Stores the account login time in the database
    user_doc = load_user(username)
    user_doc['account_login_time'] = login_time
    save_user(user_doc)

def get_account_login_time(username):
    #Retrieves the account login time for a user from database
    if hash_username(username) in db:
        user_doc = load_user(username)
        return user_doc.get('account_login_time')
    return None

def is_account_locked(username):
    if hash_username(username) in db:
        user_doc = load_user(username)
        failed_attempts = user_doc.get('failed_attempts', 0)
        locked_time = user_doc.get('locked_time', 0)

        if failed_attempts < 3:
            return False
        elif locked_time == 0:
            user_doc['locked_time'] = time.time() + 900
            save_user(user_doc)
            return True
        elif time.time() < locked_time:
            return True
        else:
            user_doc['failed_attempts'] = 0
            user_doc['locked_time'] = 0
            save_user(user_doc)
            return False
    else:
        return False

def get_failed_attempts(username):
    #Retrieves the number of failed login attempts for a user from the database
    if hash_username(username) in db:
        user_doc = load_user(username)
        return user_doc.get('failed_attempts', 0)
    return 0

def store_failed_attempts(username):
    #Stores the number of failed login attempts in the database
    user_doc = load_user(username)
    user_doc['failed_attempts'] = 1 + get_failed_attempts(username)
    save_user(user_doc)

def reset_failed_attempts(username):
    #Resets the number of failed login attempts in the database
    user_doc = load_user(username)
    user_doc['failed_attempts'] = 0
    save_user(user_doc)

def store_session_id(username, session_id):
    #Stores the session ID in the database
    user_doc = load_user(username)
    user_doc['session_id'] = session_id
    save_user(user_doc)

def get_session_id(username):
    #Retrieves the session ID for a user from the database
    if hash_username(username) in db:
        user_doc = load_user(username)
        return user_doc.get('session_id')
    return None




