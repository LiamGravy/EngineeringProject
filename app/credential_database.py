import json, base64, os, database

#Initisalise the Credentals database
credential_db = database.couch.get("credentials", check = True)

def hash_credential_name(name):
    #Hashes the credential name to use as the document ID in CouchDB
    return database.hash_username("credential:" + name)

def save_credential(credential_doc):
    #Saves a credential document to the database
    doc_id = credential_doc["_id"]

    #create a dictionary for all the credential data
    data = {}
    for key, value in credential_doc.items():
        if key != "_id" and key != "_rev":
            data[key] = value
    
    #Use random nonce so the encryption changes every time
    nonce = database.generate_FIPS_random(12)

    #Encrypt the data with AES-GCM
    encrypted_data = database.aes.encrypt(nonce, json.dumps(data).encode(), doc_id.encode())

    #Store the now encrypted data
    store_data = {}
    store_data["_id"] = doc_id
    store_data["data"] = base64.b64encode(nonce + encrypted_data).decode()

    #_rev is the current revision, check it to avoid conflicts with other writes
    if "_rev" in credential_doc:
        store_data["_rev"] = credential_doc["_rev"]
    
    credential_db.save(store_data)

def load_credential(name):
    #Loads the credential data from the database, decrypts it and returns it as a dictionary
    doc_id = hash_credential_name(name)

    stored = credential_db[doc_id]
    raw = base64.b64decode(stored["data"])
    credential_doc = json.loads(database.aes.decrypt(raw[:12], raw[12:], doc_id.encode()))

    credential_doc["_id"] = doc_id
    credential_doc["_rev"] = stored["_rev"]
    return credential_doc

def load_all_credentials():
    #Loads all credentials from the database, decrypts them and returns them as a list of dictionaries
    credentials = []
    for row in credential_db.all_docs().rows:

        stored = credential_db[row.id]
        raw = base64.b64decode(stored["data"])

        credential_doc = json.loads(database.aes.decrypt(raw[:12], raw[12:], row.id.encode()))

        credential_doc["_id"] = row.id
        credential_doc["_rev"] = stored["_rev"]
        
        credentials.append(credential_doc)
    return credentials