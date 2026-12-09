import time, pyotp, qrcode, database, email, smtplib, logs, io, base64, os, ssl, hmac, hashlib
from email.message import EmailMessage



#Setup for emails
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 465


def create_totp(username):
    #Generate a random key and stores it in the database
    key = base64.b32encode(database.generate_FIPS_random(20)).decode()
    database.store_totp_key(username, key)

    totp = pyotp.TOTP(key).provisioning_uri(name=username, issuer_name = "Engineering")

    #Makes QR code using bytes to make it work on the webpage??
    qr = io.BytesIO() # In C this would be a pointer but python is gay
    qrcode.make(totp).save(qr, format="PNG") # Creates QR code and saves it to memory instead of a file
    qr_image = "data:image/png;base64," + base64.b64encode(qr.getvalue()).decode() #Converts the QR code to a string html can read

    logs.logging.info("2FA key stored successfully")
    return key, qr_image

def verify_totp(username, code, method):
    #Checks the 2fa code for both email and authenticator
    if method == "authenticator":
        key = database.get_totp_key(username)
        if not key:
            #Authenticator not set up yet
            logs.logging.warning(f"No authenticator key set up for user {username}")
            return False
        if pyotp.TOTP(key).verify(code,valid_window=1):
            logs.logging.info(f"Authenticator code for user {username} verified")
            return True

    elif method == "email":
        stored_code = database.get_email_code(username)
        expiry = database.get_email_expiry(username)

        if stored_code == None or expiry == 0:
            return False

        if time.time() < expiry and hmac.compare_digest(stored_code, generate_email_hash(username, code)):
            logs.logging.info(f"Email code for user {username} verified")
            database.clear_email_code(username)
            return True

    logs.logging.warning(f"2FA code for user {username} failed verification")
    return False

def generate_email_hash(username, code):
    key = os.getenv("EMAIL_SECRET_KEY").encode()
    return hmac.new(key, f"{username}:{code}".encode(), hashlib.sha256).hexdigest()

def email_2fa(username):
    logs.logging.info("Starting 2fa process")

    if database.is_account_locked(username):
        logs.logging.warning(f"User {username} account locked, cannot send 2FA code")
        return False
    
    if time.time() - database.get_email_sent_time(username) < 60 and database.get_email_sent_time(username) != 0:
        logs.logging.warning(f"User {username} sending email codes too quickly")
        return False
        
    #Creates a random 6 digit code, stores the hash of it in the database with the expiry time
    #Uses the FIPS RNG to generate random bytes, converts them to an int, Takes mod so num is between 0-999999, then pads to 6 digits if needed
    code = f"{int.from_bytes(database.generate_FIPS_random(8), 'big') % 1000000:06d}"
    database.store_email_code(username, generate_email_hash(username, code), time.time() + 300)


    #Get the email from the database
    user_email = database.get_user_email(username)
    LiamPassword = os.getenv("MFA_EMAIL_PASSWORD")
    LiamEmail = os.getenv("MFA_EMAIL")

    #Makes the email
    email = EmailMessage()
    email.set_content(f"Your 2FA code is {code}. It expires in 5 minutes.")
    email['Subject'] = "Engineering App Login Code"
    email['From'] = LiamEmail
    email['To'] = user_email

    #Sets send time to limit email to every 60 secs
    database.set_email_sent_time(username, time.time())

    #Sends the email
    try:
        logs.logging.info(f"Attempting to send 2FA code to {user_email}")
        #The default context checks the mail server certificate and name
        server = smtplib.SMTP_SSL(SMTP_SERVER, SMTP_PORT, context=ssl.create_default_context())
        server.login(LiamEmail, LiamPassword)
        server.sendmail(LiamEmail, user_email, email.as_string())
        logs.logging.info(f"2FA code sent to {user_email} successfully")
        server.quit()
        return True
    except Exception as err:
        logs.logging.warning(f"Failed to send 2FA code to {user_email}: {err}")
        return False

