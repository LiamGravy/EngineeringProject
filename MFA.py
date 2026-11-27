import time, pyotp, qrcode, database, email, smtplib, logs, secrets, io, base64, os
from email.message import EmailMessage
from werkzeug.security import generate_password_hash, check_password_hash


#Setup for emails
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 465


def create_totp(username):
    #Generate a random key and stores it in the database
    key = pyotp.random_base32()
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
            #Authenticator not set up yet, so it can never pass (avoids a crash)
            logs.logging.warning(f"No authenticator key set up for user {username}")
            return False
        if pyotp.TOTP(key).verify(code, valid_window=1):
            logs.logging.info(f"Authenticator code for user {username} verified")
            return True

    elif method == "email":
        stored_code = database.get_email_code(username)
        expiry = database.get_email_expiry(username)
        if time.time() < expiry and check_password_hash(stored_code, code):
            logs.logging.info(f"Email code for user {username} verified")
            return True

    logs.logging.warning(f"2FA code for user {username} failed verification")
    return False

def email_2fa(username):
    logs.logging.info("Starting 2fa process")


    #Create a random 6 digit code the f string and :06d pads it if its less than 6 digits, 
    #Then stores the hash of it in the database with the expiry time
    #Liams dumb method of random number betwee 100000 and 999999 is dumb
    code = f"{secrets.randbelow(1000000):06d}"
    database.store_email_code(username, generate_password_hash(code), time.time() + 300)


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

    #Sends the email
    try:
        logs.logging.info(f"Attempting to send 2FA code to {user_email}")
        server = smtplib.SMTP_SSL(SMTP_SERVER, SMTP_PORT)
        server.login(LiamEmail, LiamPassword)
        server.sendmail(LiamEmail, user_email, email.as_string())
        logs.logging.info(f"2FA code sent to {user_email} successfully")
        server.quit()
        return True
    except Exception as err:
        logs.logging.warning(f"Failed to send 2FA code to {user_email}: {err}")
        return False

