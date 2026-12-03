# Credential Rotation and Tracker (Application One)

### The Assignment Brief

We were tasked to work as cyber security engineers for Company X to build on an existing browser based internal tool to track and rotate API keys and TLS certifcates before they expire. 
With the requirements:

# Requirements

**1.** Credential (API and Certificate) rotation, generation and lifecycle tracking must comply with the **Application Security and Development STIG** and the **Web Server STIG**
---
**2.** Logging must comply with the **Application Security and Development STIG**
---
**3.** TLS must use a **NIST SP 800-52** recommended cipher suite, and the application must only be reached over **HTTPS**
---
**4.** A Security assessment must be carried out on **both** the original and final implementation of the app
---
**5.** The application must be checked against **all** other relevant STIG or SRG's
---
**6.** Where it is not possible to be compliant, **justify** why and suggest a **timeline** for when it can be fixed
---
**7.** We must use the **NGINX Ingress Controller** but we may change anything else

### The Inital Application

#### Structure
```
Original/
---docker-compose.yml
---flask_app.py
---flask_dockerfile
---nginx.conf
---nginx_dockerfile
---requirements.txt
---templates/
   ---index.html
   ---revoke.html
```

### The Final Application

#### Structure
```
Final/
---.gitignore
---.env (hidden and not in git)
---Makefile
---docker-compose.yml
---couchdb_dockerfile
---flask_dockerfile
---nginx_dockerfile
---nginx.conf
---couch-setup.sh
---make-certs.sh
---requirements.txt
---app/
   ---web_app.py
   ---database.py
   ---credential_registry.py
   ---credential_database.py
   ---MFA.py
   ---logs.py
---templates/
   ---login.html
   ---2fa.html
   ---qr_setup.html
   ---tracker.html
   ---create.html
---static/
   ---login.css
   ---2fa.css
   ---qr_setup.css
   ---tracker.css
   ---create.css
---certs/(hidden and not in git)
   ---ca.crt
   ---ca.key
   ---ca.srl
   ---couchdb.crt
   ---couchdb.key
   ---flask.crt
   ---flask.key
   ---nginx.crt
   ---nginx.key
```
