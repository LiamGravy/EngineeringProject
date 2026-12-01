import secrets, datetime, logs, hashlib

# Hashes a value using SHA-256 and returns the hex digest
def sha256_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()

def generate_value():
    #Makes a random 64 character hex secret
    return secrets.token_hex(64)

#Holds all the tracked credentials
REGISTRY = {
    "payments-api-key": {"value": secrets.token_hex(32), "expires": datetime.date(2026, 5, 12), "hashed_value": None},
    "partner-tls-cert": {"value": secrets.token_hex(32), "expires": datetime.date(2026, 9, 20), "hashed_value": None},
}

#This goes throough the registry as a loop, hashes the value and then chucks it in the hashed value column so I can call that instead of the actual value.
for cred in REGISTRY.values():
    cred["hashed_value"] = sha256_hash(cred["value"])

def get_sorted_credentials():
    #Returns the credentials as a list sorted soonest-expiring first
    return sorted(REGISTRY.items(), key=lambda item: item[1]["expires"])

def create_credential(name, expires_date):
    #Adds a new credential with a random value, return False if the name exists
    if name in REGISTRY:
        logs.logging.warning(f"Credential {name} already exists")
        return False

    new_value = generate_value()
    REGISTRY[name] = {"value": new_value, "expires": expires_date, "hashed_value": sha256_hash(new_value)}
    logs.logging.info(f"Credential {name} created")
    return True


def rotate_credential(name):
    #Gives the credential a new value and sets expiry to 1 year
    if name not in REGISTRY:
        logs.logging.warning(f"Tried to rotate unknown credential {name[:64]!r}")
        return False
    new_value = generate_value()
    REGISTRY[name]["value"] = new_value
    REGISTRY[name]["expires"] = datetime.date.today() + datetime.timedelta(days=365)
    REGISTRY[name]["hashed_value"] = sha256_hash(new_value)
    logs.logging.info(f"Credential {name} rotated")
    return True


def revoke_credential(name):
    #Removes the credential from the registry
    if name not in REGISTRY:
        logs.logging.warning(f"Tried to revoke unknown credential {name[:64]!r}")
        return False

    del REGISTRY[name]
    logs.logging.info(f"Credential {name} revoked")
    return True
