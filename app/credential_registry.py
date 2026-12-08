import database, datetime, logs, hashlib, credential_database

# Hashes a value using SHA-256 and returns the hex digest
def sha256_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()

def generate_value():
    #Makes a random 128 character hex secret
    return database.generate_FIPS_random(64).hex()

def current_time():
    #Returns the current time in UTC
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def credential_exists(name):
    #Checks if a credential exists in the database
    return credential_database.hash_credential_name(name) in credential_database.credential_db

def access_tracking(credential, action, username, old_hash, new_hash):
    #Records the action taken on a credential 
    credential["history"].append({
        "action": action,
        "by" : username,
        "time": current_time(),
        "old_hash": old_hash,
        "new_hash": new_hash
    })

def get_sorted_credentials(status="active"):
    #Returns the credentials with status , sorted by soonest expiring first
    credentials = []
    for credential in credential_database.load_all_credentials():
        if credential["status"] == status:
            credentials.append((credential["name"], credential))
    return sorted(credentials, key=lambda item: item[1]["expires"])

def create_credential(name, expiry_date, username):
    #Creates a new credential with a name, expiry date and the username of the person creating it
    if credential_exists(name):
        logs.logging.warning(f"User {username!r} tried to create credential {name!r} which already exists")
        return None

    new_value = generate_value()
    new_hash = f"sha256:{sha256_hash(new_value)}"
    credential = {
        "_id": credential_database.hash_credential_name(name),
        "name": name,
        "value": new_value,
        "hashed_value": new_hash,
        "expires": expiry_date.isoformat(),
        "status": "active",
        "history": []
    }
    access_tracking(credential, "created", username, None, new_hash)
    credential_database.save_credential(credential)
    logs.logging.info(f"Credential {name!r} created by {username!r}")
    #Returns the new value so it can be shown to the user once
    return new_value

def rotate_credential(name, username):
    #Gives the credential a new value and sets expiry to 1 year
    if not credential_exists(name):
        logs.logging.warning(f"User {username!r} tried to rotate unknown credential {name[:64]!r}")
        return None
    
    credential = credential_database.load_credential(name)
    if credential["status"] != "active":
        logs.logging.warning(f"User {username!r} tried to rotate revoked credential {name!r}")
        return None
    
    #Get old hash so it can be recorded in history
    old_hash = credential["hashed_value"]
    
    #Create a new credential and hash it
    new_value = generate_value()
    credential["value"] = new_value
    credential["hashed_value"] = f"sha256:{sha256_hash(new_value)}"

    #Set the new expiry date
    credential["expires"] = (datetime.date.today() + datetime.timedelta(days=365)).isoformat()

    #Add to the history log
    access_tracking(credential, "rotated", username, old_hash, credential["hashed_value"])

    #Save it
    credential_database.save_credential(credential)
    logs.logging.info(f"Credential {name!r} rotated by {username!r}")
    #Returns the new value so it can be shown to the user once
    return new_value

def revoke_credential(name, username):
    #Revokes credential

    
    if not credential_exists(name):
        logs.logging.warning(f"User {username!r} tried to revoke unknown credential {name[:64]!r}")
        return False

    credential = credential_database.load_credential(name)
    if credential["status"] != "active":
        logs.logging.warning(f"User {username!r} tried to revoke already revoked credential {name!r}")
        return False  

    credential["status"] = "revoked"
    del credential["value"] #Deletes the value

    #Add to the history log
    access_tracking(credential, "revoked", username, credential["hashed_value"], None)

    #Save it
    credential_database.save_credential(credential)
    logs.logging.info(f"Credential {name!r} revoked by {username!r}")
    return True
