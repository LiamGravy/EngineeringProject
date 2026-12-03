# Credential Rotation and Tracker (Application One)

### The Assignment Brief

We were tasked to work as cyber security engineers for Company X to build on an existing browser based internal tool to track and rotate API keys and TLS certificates before they expire. 
With the requirements:

# Requirements

1. Credential (API and Certificate) rotation, generation and lifecycle tracking must comply with the **Application Security and Development STIG** and the **Web Server STIG**
---
2. Logging must comply with the **Application Security and Development STIG**
---
3. TLS must use a **NIST SP 800-52** recommended cipher suite, and the application must only be reached over **HTTPS**
---
4. A Security assessment must be carried out on **both** the original and final implementation of the app
---
5. The application must be checked against **all** other relevant STIG or SRG's
---
6. Where it is not possible to be compliant, **justify** why and suggest a **timeline** for when it can be fixed
---
7. We must use the **NGINX Ingress Controller** but we may change anything else

### The Initial Application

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
### Starting the Original
### Initial Crashes
1. Running `docker compose up` failed due to a bug in the **flask_dockerfile** with `CMD ["python", "app.py", Debug=True]`
2. NGINX crashes, exiting immediately as the TLS/SSL code was commented out within the **nginx.conf** file

### Initial Crash Solutions
1. We removed the "Debug=True" line from the **flask_dockerfile** as it was causing the crash due to not being within quotes. It also was never used by the application and so we deleted it, fixing the issue 
2. We uncommented the TLS/SSL code allowing NGINX to start, with warnings due to `no cipher match` associated with the algorithms: `TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256` as the `ssl_ciphers` config flag sets TLS 1.2 ciphers and all of the ciphers listed are for TLS 1.3

### Running the Original
Once the orignal application ran it loaded the following web page

<img width="416" height="243" alt="image" src="https://github.com/user-attachments/assets/1ad99187-f5ce-4b5e-95d5-8b6ad20e41d8" />

### Missing and broken functionality
With the original app running it was filled with missing or broken functions they are listed below

1. **The rotate button doesn’t work**: When clicked the webpage returned an error `403 admin access required` and with no option to login as admin we could never rotate a credential
2. **No revoke**:  A revoke.html exists but there is not a route to get to it, as it is commented out with a `#TODO`
3. **No create**: There is no way to create a new credential but it is a requirement
4. **Broken Rotate**: Even if a credential could be rotated the `expires` time is hardcoded to "1/1/2027" when it should be based dynamically from the current time
5. **The credentials are hardcoded**: The credentials are hardcoded in `flask_app.py` within the `REGISTRY` dictionary, they should be stored so credentials remain even after a reboot

### Testing for security issues
In order to test compare our work with the original piece of code we received, we did before and after tests using specific vulnerabilities scanners. First we used Grype, and then we used Docker Scout. When the programme was complete we then asked the AI agent Claude to inspect our code and create a STIG compliance report. 
#### Grype and Docker Containers
##### Flask
After getting the initial flask container to run, we tested it with the vulnerability scanner 'grype'. It returned 708 critical errors. 

<img width="789" height="60" alt="image" src="https://github.com/user-attachments/assets/207ccb61-a989-4794-9049-182895b4f15b" />

We then added the line into the flask_dockerfile
```
RUN apt-get update && apt-get upgrade -y
```
This allowed flask to update and upgrade existing packages. This resolved every single critical vulnerability that grype was able to find. The remaining vulnerabilities were either marked as (won't fix) meaning the package maintainers have decided not to backport fixes to this release, so doing standard OS package updates and upgrades won't resolve them. Or, after performing a risk analysis on the remaining vulnerabilities, they did not pose a risk to our flask-application.

<img width="789" height="60" alt="image" src="https://github.com/user-attachments/assets/0f603f33-970c-4a9a-b0a1-694ea8c55c68" />

##### NGINX
After we got NGINX to run, we started off by doing a Grype scan on the container. It returned 16 critical vulnerabilities. Including two vulnerabilities marked KEV (Known Exploited Vulnerabilities).

<img width="797" height="110" alt="image" src="https://github.com/user-attachments/assets/9e9e18d5-959f-469e-abc5-f58264bd4bae" />

We then added the line below into the NGINX Dockerfile
```
RUN apk upgrade --no-cache
```

This allowed NGINX to upgrade all installed Alpine Linux OS packages We did --no-cache to help keep the docker image smaller. Doing this, resolved every single critical vulnerability that grype originally able to find. The remaining 4 vulnerabilities, are only of medium severity and showed no way to fix them.

<img width="568" height="50" alt="image" src="https://github.com/user-attachments/assets/69946e04-7f1d-4e5a-bdcb-61a58784bc60" />

After running
```
sudo docker compose build --pull
```
We were able to reduce the total vulnerabilities to 3, as it pulled a newer version of NGINX.

<img width="604" height="57" alt="image" src="https://github.com/user-attachments/assets/44c0c8fc-36b9-4593-8716-2fb2958f02b2" />


##### CouchDB
After we got NGINX and Flask to work together we needed a database to store the credentials and keys. So, we used CouchDB. When initially scanning the container grype returned 16 critical vulnerabilities.

<img width="715" height="63" alt="image" src="https://github.com/user-attachments/assets/e40c7960-7c12-46ad-aecc-881518761fa5" />

We then added the line below into the CouchDB Dockerfile. We ran as root to perform a system update and upgrade. It was only root whilst building the container. Whilst the container was running it was running as a standard user
```
USER root
RUN apt-get update && apt-get upgrade -y
```
Whilst this did not fix the critical vulnerabilities it is still good to have to help keep the system up-to-date. The critical vulnerabilities below are all unable to be fixed as the package maintainers have decided not to backport fixes to this release, so doing standard OS package updates and upgrades won't resolve them.
<img width="1138" height="270" alt="image" src="https://github.com/user-attachments/assets/726517aa-c5c4-4bc9-9662-e5a7e77af9ad" />

#### Docker inspect + jq
We then decided to test our application using docker inspect + jq (JSON Query). This is going to allow us to interrogate low-level image metadata, environment variables, entrypoints and root filesystem layers. Because docker inspect dumps it as a JSON document, we are using jq to to filter through the metadata.
##### Flask
Using docker inspect on the original Flask container shows us that
1. The User is null. When no user is defined in docker it defaults to root.
2. It is also running an outdated Python Version 3.8.20, which reached end-of-life in October 2024.
3. It is running with debug mode on. This can leak stack traces and source code.
```
{
  "User": null,
  "Env": [
    "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG=C.UTF-8",
    "GPG_KEY=E3FF2839C048B25C084DEBE9B26995E310250568",
    "PYTHON_VERSION=3.8.20"
  ],
  "Entrypoint": null,
  "Cmd": [
    "python",
    "app.py",
    "Debug=On"
  ],
  "ExposedPorts": {
    "5000/tcp": {}
  }
}
```

After Making changes to our programme, we tested the finished application and the result was this.
1. We created a dedicated user for flask and removed root privileges
2. Using a more up to date version of Python, this versions end of life is October 2029
3. Instead of running python app.py directly, the up-to-date application runs it through Gunicorn.
```
{
  "User": "flaskuser",
  "Env": [
    "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG=C.UTF-8",
    "GPG_KEY=7169605F62C751356D054A26A821E680E5FA6305",
    "PYTHON_VERSION=3.13.18",
    "PYTHON_SHA256=abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68"
  ],
  "Entrypoint": null,
  "Cmd": [
    "gunicorn",
    "--bind",
    "0.0.0.0:5000",
    "--workers",
    "1",
    "--threads",
    "4",
    "--certfile",
    "/certs/flask.crt",
    "--keyfile",
    "/certs/flask.key",
    "--ciphers",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "web_app:app"
  ],
  "ExposedPorts": {
    "5000/tcp": {}
  }
}
```


##### NGINX
Using docker inspect on the original NGINX container shows us that
1. NGINX is running as root. Null in docker, means it defaults to root.
```
{
  "User": null,
  "Env": [
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "NGINX_VERSION=1.31.10",
    "PKG_RELEASE=1",
    "DYNPKG_RELEASE=1",
    "NJS_VERSION=1.0.2",
    "NJS_RELEASE=1",
    "ACME_VERSION=0.4.2"
  ],
  "Entrypoint": [
    "/docker-entrypoint.sh"
  ],
  "Cmd": [
    "nginx",
    "-g",
    "daemon off;"
  ],
  "ExposedPorts": {
    "80/tcp": {}
  }
}

```

After making changes to our programme, we tested the finished application and the result was this
1. Dedicated nginx user, removed root access.
```
{
  "User": "nginx",
  "Env": [
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "NGINX_VERSION=1.31.10",
    "PKG_RELEASE=1",
    "DYNPKG_RELEASE=1",
    "NJS_VERSION=1.0.2",
    "NJS_RELEASE=1",
    "ACME_VERSION=0.4.2"
  ],
  "Entrypoint": [
    "/docker-entrypoint.sh"
  ],
  "Cmd": [
    "nginx",
    "-g",
    "daemon off;"
  ],
  "ExposedPorts": {
    "80/tcp": {}
  }
}

```

##### CouchDB
Using this on the original CouchDB container shows us that
1. CouchDB is running as a root user.
There are also 3 exposed ports found. Whilst not inherently dangerous if CouchDB happened to be misconfigured then they could published to the host.
We ran docker ps and found that none of the ports were exposed to the host.
```
{
  "User": null,
  "Env": [
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "GPG_COUCH_KEY=390EF70BB1EA12B2773962950EE62FB37A00258D",
    "COUCHDB_VERSION=3.5.3"
  ],
  "Entrypoint": [
    "tini",
    "--",
    "/docker-entrypoint.sh"
  ],
  "Cmd": [
    "/opt/couchdb/bin/couchdb"
  ],
  "ExposedPorts": {
    "4369/tcp": {},
    "5984/tcp": {},
    "9100/tcp": {}
  }
}

```
After making changes to out programme, we tested the finished application and the result was this
1. Not running as root, has a dedicated CouchDB user.
```
{
  "User": "couchdb",
  "Env": [
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "GPG_COUCH_KEY=390EF70BB1EA12B2773962950EE62FB37A00258D",
    "COUCHDB_VERSION=3.5.3"
  ],
  "Entrypoint": [
    "tini",
    "--",
    "/docker-entrypoint.sh"
  ],
  "Cmd": [
    "/opt/couchdb/bin/couchdb"
  ],
  "ExposedPorts": {
    "4369/tcp": {},
    "5984/tcp": {},
    "9100/tcp": {}
  }
}

```


### The Final Application

### Structure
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
