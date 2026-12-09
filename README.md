# Credential Rotation and Tracker (Application One)

## The Assignment Brief

We were tasked to work as cyber security engineers for Company X to build on an existing browser based internal tool to track and rotate API keys and TLS certificates before they expire. 
With the requirements:

### Requirements

1. Credential (API and Certificate) rotation, generation and lifecycle tracking must comply with the **Application Security and Development STIG** and the **Web Server SRG**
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

## The Initial Application

### Structure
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
#### Initial Crashes
1. Running `docker compose up` failed due to a bug in the **flask_dockerfile** with `CMD ["python", "app.py", Debug=On]`
2. NGINX crashes, exiting immediately as the TLS/SSL code was commented out within the **nginx.conf** file

#### Initial Crash Solutions
1. We removed the "Debug=True" line from the **flask_dockerfile** as it was causing the crash due to not being within quotes. It also was never used by the application and so we deleted it, fixing the issue 
2. We uncommented the TLS/SSL code however this crashed with error `no cipher match` associated with the algorithms: `TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256` as the `ssl_ciphers` config flag sets TLS 1.2 ciphers and all of the ciphers listed are for TLS 1.3 so to temporarily fix this we added a TLS1.2 cipher so NGINX would start. This will be removed in the final app, this just allows us to test the original.  

### Running the Original
Once the orignal application ran it loaded the following web page

<img width="416" height="243" alt="image" src="Images/image1.png" />

### Missing and broken functionality
After fixing the initial issues we found the running app was filled with missing or broken functions, listed below:

1. **The rotate button doesn’t work**: When clicked the webpage returned an error `403 admin access required` and with no option to login as admin we could never rotate a credential
2. **No revoke**:  A revoke.html exists but there is not a route to get to it, as it is commented out with a `#TODO`
3. **No create**: There is no way to create a new credential but it is a requirement
4. **Broken Rotate**: Even if a credential could be rotated the `expires` time is hardcoded to "1/1/2027" when it should be based dynamically from the current time
5. **The credentials are hardcoded**: The credentials are hardcoded in `flask_app.py` within the `REGISTRY` dictionary, they should be stored so credentials remain even after a reboot
6. **Dates are sorted incorrectly**: The 5th December 2026 is listed as before the 20th September 2026

## Testing for security issues (Original Application)
To assess the security of our given application and identifiy vulnerabilities or malicious code we used several automated tools along with manual code review.

The tools we used:
1. **Grype**: Grype is a tool that scans docker containers for known CVEs within the containers packages and libraries. We chose this tool because it is fast, open source and categorises the vulnerabilities from CRITICAL to LOW making it easy to identify the important vulnerabilites.
2. **Docker Inspect**: Docker Inspect  displays the configuration of a container, allowing us to see what permissions it has or what user it runs as. This allows us to identify configuration issues such as containers running with root access when it is not strictly necessary
3. **Claude AI generated STIG Assessement**: Following advice from the module leader, we prompted Claude Opus 5.5 to read through the given application and check every CAT 1 rule in the Application Security and Development and Web Server SRG stigs and to generate a report. Allowing us to quickly identify major problems within the code. We checked the report with manual code review agaisnt the STIG checklists
4. !!!!!!!!!!!!!!! NEED TO RUN NETWORK SCAN TOOLS!!!!!!!!!!!!!!!!!!!!
   !!!!!!!!!!!!!!! As one of the vulnerabilities is being able to use NMAP and curl to inject the X-admin header and gain admin access !!!!!!!!!!!!!!
   **Nmap** Nmap is a port scanner, it is used to check which ports and services each container exposes. Along with which TLS versions and ciphers the server accepts. This allows us to check what an external attacker may be able to see or access. We can test exposed ports by using curl to try inject commands and bypass security checks.


### Grype and Docker Containers
Grype scans the docker containers for vulnerabilities in the libraries and packages within the container and so we ran it across all of the containers in the original application.
#### Flask
```CMD: grype original-flask```

<img width="789" height="60" alt="image" src="Images/image2.png" />

Returned 708 critical vulnerabilities with all due to outdated and unpatched libraries. 

#### NGINX
```CMD: grype original-nginx```

<img width="797" height="110" alt="image" src="Images/image4.png" />

Returned 16 critical vulnerabilities, and two vulnerabilities on the KEV (Known Exploited Vulnerabilities) list, meaning they are actively being used by attackers. One of these was critical (`brotli-libs`) and the other was high (`libxslt`).

### Docker inspect + jq
Grype finds known vulnerabilities in packages and libraries. It doesnt check the setup of the containers for this we used `Docker Inspect`, which shows a containers configuration with "JSON Query" allowing us to filter for only the parts we need. We have used it to:
1. Check which user each container runs as
2. What software versions it is using
3. Its starting commands
4. What ports it exposes
This allowed us to find configuration problems like containers running with root access. 
#### Flask
Using docker inspect on the original Flask container shows us that

1. The User is null. When no user is defined in docker it defaults to root
2. It is running an outdated Python Version 3.8.20, which reached end-of-life in October 2024
3. The start command tries to pass "Debug=On", but the app never reads it so it does nothing
4. The start command is running the app.py directly this means it is running on Flasks development server which throws a warning saying `WARNING: This is a development server. Do not use it in a production deployment. Use a production WSGI server instead.`

<details>
<summary>Docker Inspect Output (Flask)</summary>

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
</details>

#### NGINX
Using docker inspect on the original NGINX container shows us that

1. NGINX is running as root. Null in docker, means it defaults to root.

<details>
<summary>Docker Inspect Output (NGINX)</summary>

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
</details>

### AI assisted STIG Assessment
Module Leader Dr Majid Mumtaz suggested we ask an ai agent (Claude) to conduct an security assessment of the original and final application agaisnt the relevant stigs the prompt used is as follows:
Analyse the provided folder "Project 1" it contains a web credential tracking and rotation application you must conduct a security assessement using the category 1 STIGS: "Application Development and Security STIG, Web Server SRG and any other stigs you find relevant". Present the results in a markdown format to be used in a README.md presentation. 

#### The Output
Claude reviewed the original code, configuration and images against every CAT I rule in the **ASD STIG** (34) and **Web Server SRG** (6). 12 rules don't apply to this app (SAML, XML, PKI login, etc.) and are left out of the chart.

```mermaid
%%{init: {'theme':'base', 'themeVariables': {
  'pie1':'#d4351c', 'pie2':'#f47738', 'pie3':'#00703c',
  'pieTitleTextColor':'#8b949e', 'pieLegendTextColor':'#8b949e',
  'pieSectionTextColor':'#ffffff', 'pieStrokeColor':'#ffffff',
  'pieOuterStrokeWidth':'0px'}}}%%
pie showData title Original app against 28 applicable CAT I rules
    "Not met" : 13
    "Can't assess: no login exists" : 9
    "Met" : 6
```

The original failed **13 of the 19 rules that could be tested (68%)**. The other 9 cover passwords and sessions, which the app didn't have.

| Finding | Rules |
|---|---|
| **No authentication**: the only admin check was an `X-Admin: true` header anyone could send, with unlimited attempts | V-222425, V-222522, V-222432, V-222662 |
| **Root containers** running Flask's development server on end-of-life Python 3.8 | V-222430, V-279029, V-222658 |
| **Unencrypted traffic**: plain HTTP from NGINX to Flask, and an invalid TLS cipher list | V-222596, V-206434 |
| **Secrets exposed**: private key built into the image, hard-coded secrets in code, and new secrets written to the log in plaintext | V-222642, Req 2 |
| **Weak credentials**: secrets made from a hash of the current time and stored unencrypted | V-222588, V-206390, Req 1 |

<details>
<summary><b>Full rule-by-rule results (40 rules)</b></summary>

| Vuln ID | Guide | Requirement | Result | Evidence |
|---|---|---|---|---|
| V-222425 | ASD | Enforce authorised access | Not met | Credential list public; admin check is a spoofable header |
| V-222430 | ASD | No excessive permissions | Not met | Both containers run as root |
| V-222432 | ASD | Max 3 failed logins in 15 min | Not met | Unlimited attempts against the admin check |
| V-222522 | ASD | Uniquely identify and authenticate users | Not met | No user accounts |
| V-222588 | ASD | Protect stored data from modification | Not met | Plaintext in-memory dict; anyone can trigger rotation |
| V-222596 | ASD | Protect transmitted information | Not met | NGINX to Flask over plain HTTP |
| V-222642 | ASD | No embedded authentication data | Not met | Private key generated in image; hard-coded secrets in source |
| V-222658 | ASD | All products supported | Not met | Python 3.8 (end of life Oct 2024); nothing pinned |
| V-222659 | ASD | Decommission unsupported applications | Not met | No process; end-of-life Python in use |
| V-222662 | ASD | Change default passwords | Not met | Fixed, unchangeable `X-Admin: true` value |
| V-222536 | ASD | 15-character minimum password | Can't assess | No passwords exist |
| V-222542 | ASD | Store only hashed passwords | Can't assess | No passwords exist |
| V-222543 | ASD | Protect passwords in transit | Can't assess | No passwords exist |
| V-222554 | ASD | Don't display passwords in clear text | Can't assess | No passwords exist |
| V-222577 | ASD | Don't expose session IDs | Can't assess | No sessions exist |
| V-222578 | ASD | Destroy sessions on logout | Can't assess | No sessions or logout |
| V-222585 | ASD | Fail securely | Met | Unknown credentials return a generic 404 |
| V-222601 | ASD | No sensitive data in hidden fields | Met | No hidden fields |
| V-222602 | ASD | Protect from cross-site scripting | Met | Jinja auto-escaping |
| V-222604 | ASD | Protect from command injection | Met | No shell or `eval` use |
| V-222609 | ASD | Handle input safely | Met | Only input (credential name) checked against the registry |
| V-222612 | ASD | Not vulnerable to overflow attacks | Met | Python application code |
| V-222555 | ASD | Cryptographic module login | N/A | No crypto module login |
| V-222589 | ASD | Cryptography for DoW information | N/A | No DoW information |
| V-222607 | ASD | SQL injection | N/A | No database |
| V-222643 | ASD | Classification markings | N/A | No classified information |
| V-222399 | ASD | WS-Security timestamps | N/A | Not used |
| V-222400 | ASD | WS-Security / SAML validity periods | N/A | Not used |
| V-222403 | ASD | SAML NotOnOrAfter | N/A | Not used |
| V-222404 | ASD | SAML time limits / OneTimeUse | N/A | Not used |
| V-222550 | ASD | PKI certificate path validation | N/A | No PKI login |
| V-222551 | ASD | Protect PKI private key | N/A | No PKI login |
| V-222608 | ASD | XML attacks | N/A | No XML |
| V-222620 | ASD | Separate DMZ segment | N/A | Not in a DoW DMZ |
| V-206390 | Web SRG | Approved crypto for stored data | Not met | Stored secrets not encrypted |
| V-206434 | Web SRG | TLS for data in transit | Not met | Internal HTTP; invalid cipher list with non-FIPS suite |
| V-279029 | Web SRG | Supported web server version | Not met | Flask development server on end-of-life Python |
| V-206387 | Web SRG | Encrypt passwords in transit | Can't assess | No passwords exist |
| V-206399 | Web SRG | FIPS random session IDs | Can't assess | No sessions exist |
| V-206431 | Web SRG | Encrypt stored user IDs and passwords | Can't assess | No user accounts |

</details>

### Nmap Scan
Grype and Docker Inspect look at the containers, and the AI report looks at the code. Nmap looks at the application from the network by mapping which ports are open and what is running on them.


We ran the Nmap scan on the docker network using the following command:
```CMD: docker run --rm --network original_default instrumentisto/nmap -Pn -sV -p- nginx flask```

#### NGINX
Below is the Nmap scan report for the NGINX container:

<img alt="Nmap scan of the original NGINX container" src="Images/nmapNginxO.png" />

This showed us that:
1. NGINX only has port `443` open using HTTPS (ssl/http means https)
2. The version of NGINX is displayed as (`nginx 1.31.10`), this is a vulnerability as an attacker can use the nginx version to search for exploits associated with the version. 

#### Flask
Below is the Nmap scan report for the Flask container:

<img alt="Nmap scan of the original Flask container" src="Images/nmapFlaskO.png" />

This shows is that:
1. Flask only has port `5000` open using `http`. This means everything NGINX passes to Flask, including credential names, expiry dates and the X-Admin header is sent unencrypted inside the network and is a massive vulnerability
2. Flask is running `Werkzeug httpd 3.0.6`, which is Flask's development server on `Python 3.8.20` which is end of life and needs updating (we also found this with docker inspect)


## The Final Application
Our final application design is considerably different to the original as we opted to rebuild the app from scratch due to the number of stig vulnerabilities, lack of functionality and to better understand how the program operates if built from ground up.

We restructured the app into a modular design where each element was seperated into its own file to help make the code cleaner and much easier to read and understand.

We also added all the features that the orignal stig report noted, which in turn exposed the program to more STIG rules we had to meet so those were also met. 

### Added Features

| # | Feature | Description |
|---|---|---|
| 1 | **Login** | Added a login feature for an admin account with username and password (16+ characters, hashed using FIPS approved PBKDF2-SHA256) |
| 2 | **Multi-Factor Authentication** | Added MFA with Authenticator App (TOTP) support or a 6 digit email verification code |
| 3 | **Account Lockout** | Accounts get locked for 15 minutes after 3 failed login attempts (in line with STIG compliance) |
| 4 | **Sessions** | Added Flask Sessions, to only allow authenticated access for 5 minutes after login, and to revoke access after a logout |
| 5 | **Create Credentials** | Added the ability to create a Credential with validation checks |
| 6 | **Rotate Credentials** | Fixed the rotate credential button, generates a new random value and expiry is set to 1 year from rotate date |
| 7 | **Revoke Credentials** | Added the ability to revoke a credential, which deletes its value and moves it to a revoked list |
| 8 | **Expiry Sorting** | Fixed the expiry sorting so it sorts by date, soonest first |
| 9 | **Secure Credential Generation** | New credentials are 512-bit random values generated by a FIPS approved SSL random number generator (CTR_DRBG) |
| 10 | **Credential History** | Added a record of every create, rotate and revoke, with the user who did it, when, and a hash of the old and new values |
| 11 | **Database** | Added CouchDB so credentials and accounts are kept after a restart, with every record encrypted using FIPS approved AES-256-GCM |
| 12 | **Logging** | Added logging, that is displayed in docker logs and stored in log files that are kept for 30 days. |
| 13 | **HTTPS** | Web page only accepts HTTPS connections, all HTTP requests are redirected to HTTPS using FIPS-approved TLS 1.2/1.3 ciphers |
| 14 | **Encrypted Internal Communication** | Encrypted all internal communication between NGINX, Flask and CouchDB, using certificates from our own certificate authority |
| 15 | **Gunicorn** | Replaced Flask's development server with Gunicorn as it can run Flask over HTTPS |
| 16 | **Non-Root Containers** | NGINX, Flask and CouchDB each run as their own user instead of root |
| 17 | **No Secrets in code** | All passwords and keys are stored in a `.env` file that is not uploaded to Git |
| 18 | **New UI** | Redesigned the web pages in a GOV.UK style (open source) |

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


## Testing for security issues (Final Application)

### Grype and Docker Containers
#### Flask
After checking a few of the most critical vulnerabilies we found that most have been patched in updated libraries. So we decided to update all the libraries with the below command. We also changed our base python image from `python:3.8` to `python:3.13-slim` 
We then added the update line into the flask_dockerfile

```RUN apt-get update && apt-get upgrade -y```

This allowed flask to update and upgrade existing packages. This resolved all 708 critical vulnerabilies that grype was able to find.

The remaining vulnerabilities were either marked as (won't fix) meaning the package maintainers have decided not to backport fixes, so doing standard package updates and upgrades will not resolve them. Or, after performing a risk analysis, did not pose a risk to our flask app.

```CMD: grype current-flask```

<img width="789" height="60" alt="image" src="Images/image3.png" />

#### NGINX
As both KEV vulnerabilities had a fix available in a newer package version, we decided to upgrade all of the Alpine Linux packages. We added the below line into the nginx_dockerfile, using `--no-cache` to keep the docker image smaller.

```RUN apk upgrade --no-cache```

This resolved all 16 critical vulnerabilities and both KEV vulnerabilities. The remaining 4 vulnerabilities were all medium severity with no fix available.

```CMD: grype current-nginx```

<img width="568" height="50" alt="image" src="Images/image5.png" />

We then rebuilt the containers with the `--pull` flag, which downloads the newest version of the base NGINX image as we found that the newer NGINX removed one of the vulnerable packages. 

```CMD: sudo docker compose build --pull```

This reduced the remaining vulnerabilities from 4 to 3, all medium severity with no fix available.

```CMD: grype current-nginx```

<img width="604" height="57" alt="image" src="Images/image6.png" />

#### CouchDB
CouchDB was not part of the original application. We added it so credentials and accounts are kept after a restart, so it was a new container we had to assess.

```CMD: grype current-couchdb```

<img width="715" height="63" alt="image" src="Images/image7.png" />

Returned 16 critical vulnerabilities.
To keep the container up to date we added the below lines into the couchdb_dockerfile. The update has to run as `root`, but this is only while the image is being built. When the container is running, couchDB runs as `user 5984`

```
USER root
RUN apt-get update && apt-get upgrade -y
```

This did not resolve the critical vulnerabilities. All 16 are in `curl` and `libcurl4t64` and are marked (won't fix), meaning the package maintainers have decided not to backport fixes, so standard package updates will not resolve them.

```CMD: grype current-couchdb```

<img width="1138" height="270" alt="image" src="Images/image8.png" />

After a risk analysis we decided to accept these vulnerabilities. The running CouchDB container does not use curl. Our setup script does, but it runs in a separate short-lived container that only connects to our own CouchDB server inside the Docker network. All 16 have an EPSS score of under 1%, meaning they are very unlikely to be exploited. We will recheck them whenever the CouchDB base image is updated.

### Docker inspect + jq
#### Flask
After researching solutions for the problems identified we modified the app with the following fixes:
1. We created a dedicated user for flask and removed root privileges
2. Moved to an upto date python version (v3.13.18), this versions end of life is October 2029
3. Removed the "Debug=On" line as it does nothing
4. Moved from using the Flask development server to using Gunicorn which communicates over HTTPS meaning that the connection between NGINX and Flask is encrypted

<details>
<summary>Docker Inspect Output (Flask)</summary>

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
</details>

#### NGINX
After researching solutions for the problems identified we modified the app with the following fixes:
1. Created a dedicated `nginx` user so NGINX no longer runs as `root` 

<details>
<summary>Docker Inspect Output (NGINX)</summary>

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
</details>

#### CouchDB
CouchDB is new to the final application, so we ran the tests against the base couchdb:3 image like we did with the original application 


Using Docker Inspect on the default couchdb:3 image shows us that
1. CouchDB is running as a root user.
2. There are 3 exposed ports `4369`, `5984` and `9100` 

<details>
<summary>Docker Inspect Output (CouchDB)</summary>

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
</details>
After researching solutions for the problems identified we modified the app with the following fixes:
1. Created a user `couchdb` so it no longer runs as `root`

<details>
<summary>Docker Inspect Output (CouchDB)</summary>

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
</details>

### Nmap Scan
We ran the same Nmap scan on the final application's docker network, this time including the new CouchDB container:

```CMD: docker run --rm --network current_default instrumentisto/nmap -Pn -sV -p- nginx flask couchdb```

#### NGINX
Below is the Nmap scan report for the NGINX container:

<img alt="Nmap scan of the final NGINX container" src="Images/nmapNGINXF.png" />

This shows us that:
1. NGINX now has port `8080` open using `http` and port `8443` using HTTPS (`ssl/http`). However within the `NGINX.conf` port 8080 redirects to HTTPs so the app is only accessible via https. Code is below

```
server {
    listen 8080 default_server;
    listen [::]:8080 default_server;
    server_name localhost;
    return 301 https://$server_name$request_uri;
} 
```
2. NGINX now uses ports above 1024, so it no longer needs root access to run
3. The NGINX version is now hidden as we added the line `server_tokens off` to the `nginx.conf` file

#### Flask
Below is the Nmap scan report for the Flask container:

<img alt="Nmap scan of the final Flask container" src="Images/nmapFlaskF.png" />

This shows us that:
1. Flask's port `5000` now uses HTTPS (`ssl/http`) instead of plain `http`. This means everything NGINX passes to Flask is now encrypted inside the network, fixing the biggest vulnerability found in the original scan
2. Flask is now running on `Gunicorn` instead of Flask's development server, and the version is no longer displayed

#### CouchDB
Below is the Nmap scan report for the new CouchDB container:

<img alt="Nmap scan of the final CouchDB container" src="Images/nmapCouchdbF.png" />

This shows us that:
1. CouchDB has port `6984` open using HTTPS (`ssl/http`). This is the only port our application uses to connect to the database
2. CouchDB's default port `5984` is still open using plain `http`. Our application never uses it and it is not published outside the docker network, so we have accepted this as a low risk. It could be closed in the future by limiting it to the container itself

### Curl
#### What is Curl?
Curl (Client URL, cURL) is a command line tool for transferring data to and from servers using URLs. It lets you communicate with a server and lets you specify the data you want to send.

#### How we did it
We used this line in a terminal
curl -k -i -X POST -H "X-Admin: true" https://127.0.0.1/rotate/payments-api-key

curl = the name of the package
-k = This skips TLS/SSL certificate verification so curl does not fail on the self signed certificates
-i = This just includes the headers, the HTTP response headers like 200 etc.
-X POST = This is the HTTP method. Curl defaults to GET. So this forces it to send a POST instead.
-H “X-Admin: true” = This is a custom HTTP header, even though we should not be able to, we have told Flask we are admin.

#### The Testing
##### Original Application
We tested the original application with the command above, with and without the -H “X-Admin: true”
Without -H “X-Admin: true”
![Curl without Header](/Images/curloriginalnoheader.png)
This is the response we want, Admin Access is required.

Afterwards I tested the Original application with the header.
![Curl With Header](/Images/curloriginalwithheader.png)

<<<<<<< HEAD
This is not the result we want, it allows anyone to be admin and make changes to the keys.

##### Finished Application
Then we tested the Finished Application

=======
This is not the result we want, it allows anyone to be admin and rotate the credentials.

##### How did we fix it?
We fixed the issue, by removing X-Admin altogether. Instead we swapped to a session cookie. You get a session cookie based on the use you are logged in as, if you are a user that has permission you are allowed to access the pages. Otherwise it just redirects you back to login. We use a secret key, so you can't just fake a session cookie to gain access.

#####
Finished Application
When we finished the application, we ran the same commands as above

![Curl Tests on Finished](/Images/curlfinishedboth)

As you can see in both instances it redirects us back to the login page, which is the result we want.
>>>>>>> f9ee480e5cccaed8c960ec5affbdb0e88b4d275a


### Fuzzing Input Testing
#### What is Fuzzing?
Fuzzing is an automated software testing technique that feeds a programe unexpected, malformed or random inputs to find crashes, bugs and security weaknesses.

#### How we did it
As the testing was being done on a laptop with Arch-Linux, the packages used was ffuf-bin. It is a GO based web fuzzer. We also installed seclists as this contained a wordlist of common directory locations.

Below is the line of code we used. This command runs ffuf to test hundreds of common web paths against the nginx container over https.
ffuf -k -ac -u https://127.0.0.1/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt

ffuf = This is the package itself
-k = This allows connections to HTTPS targets with self-signed certificates
-ac = This means auto calibrate, it sends a few baseline requests first, detects what a standard “not found” looks like and then filters out the matching noise.
-u = This is the target URL, the uppercase FFUF is placeholder, ffuf will replaces FFUF with the words in the wordlist.
-w = This is pointing to the wordlist, I am using the package seclists as it contains a large number of wordlists for me to use. More specifically common.txt as this contains about 4700 common directory and filenames used to discover routes.

#### The Testing
##### Original Application
Running it against the original application brought back no errors. It was also not able to find any directories.
![ffuf Original](/Images/ffufOriginal.png)

##### Finished Application
Running it against the finished Application also brought back no errors. It was, however, able to find 4 directories:
create
login
logout
tracker

As login is the only page it should be able to access, ffuf returning a Status:200 means it is able to access it. 
Create, Logout, and Tracker all return a Status:302 this means a redirect, this is what we want to see as it redirects back to the login page. 
![ffuf Finished](/Images/ffufFinished.png)

### AI assisted STIG Assessment (Final Application)
After making our changes, we ran the same AI assisted STIG assessment again on the final application, checking it against every CAT I rule in the **ASD STIG** (34) and **Web Server SRG** (6). As before, we checked the results against the code ourselves and recorded each rule in our [STIG tracker sheet]. 11 rules do not apply to this app (SAML, XML, PKI login, WS-Security, DoW/DMZ) and are left out of the chart.

```mermaid
%%{init: {'theme':'base', 'themeVariables': {
  'pie1':'#00703c', 'pie2':'#f47738',
  'pieTitleTextColor':'#8b949e', 'pieLegendTextColor':'#8b949e',
  'pieSectionTextColor':'#ffffff', 'pieStrokeColor':'#ffffff',
  'pieOuterStrokeWidth':'0px'}}}%%
pie showData title Final app against 29 applicable CAT I rules (0 Not met)
    "Appears met" : 9
    "To confirm" : 20
```

**No CAT I rule is Not Met**, down from 13 in the original. Of the 29 applicable rules, 9 appear met from code review and 20 are addressed in code and awaiting final runtime confirmation. "To confirm" means the control is written and reviewed in the code, and the runtime evidence for many of them is now provided by the Nmap, Grype and Docker Inspect results in the sections above (for example TLS on every connection and non-root containers). The tracker will be moved to **Met** after the final test pass.

| Original problem | How the final application addresses it | Rules |
|---|---|---|
| No real authentication | Username + password login, TOTP or email 2FA, 15 minute lockout after 3 failed attempts, and a session check on every route (the spoofable `X-Admin` header is gone) | V-222425, V-222522, V-222432, V-222662 |
| Root containers, dev server, end-of-life Python | Dedicated non-root user per container, a member-only database account, Gunicorn, Python 3.13 and maintained libraries | V-222430, V-279029, V-222658 |
| Unencrypted traffic and invalid ciphers | HTTPS from browser to NGINX to Flask to CouchDB, using NIST SP 800-52 ciphers and certificates verified against our own CA | V-222543, V-222596, V-206387, V-206434 |
| Secrets in the image and logs | No keys in any image (mounted read-only at run time), `.env` kept out of Git, and secrets never written to the logs | V-222642 |
| Weak, unprotected credentials | 512-bit values from OpenSSL's CTR_DRBG, records encrypted with AES-256-GCM, document IDs HMAC-SHA256, passwords PBKDF2-SHA256 | V-222588, V-206431, V-222542 |

<details>
<summary><b>Full rule-by-rule results (40 rules)</b></summary>

| Vuln ID | Guide | Requirement | Status | How addressed / reason |
|---|---|---|---|---|
| V-222425 | ASD | Enforce authorised access | To confirm | Every route checks a logged-in session; the spoofable `X-Admin` header is removed |
| V-222430 | ASD | No excessive permissions | To confirm | Non-root users, read-only app files, member-only database account |
| V-222432 | ASD | Max 3 failed logins in 15 min | To confirm | Shared password/2FA counter, 15 minute lock |
| V-222522 | ASD | Uniquely identify and authenticate users | To confirm | Individual account with TOTP or email 2FA |
| V-222536 | ASD | 15-character minimum password | Appears met | Passwords under 16 characters are rejected |
| V-222542 | ASD | Store only cryptographic representations of passwords | To confirm | PBKDF2-SHA256, 600,000 iterations, salted |
| V-222543 | ASD | Protect passwords in transit | To confirm | HTTPS on every hop (confirmed by Nmap) |
| V-222554 | ASD | Don't display passwords as clear text | Appears met | Show-password control removed; field masked |
| V-222555 | ASD | Cryptographic module login | To confirm | No user authenticates to a cryptographic module |
| V-222577 | ASD | Don't expose session IDs | To confirm | Secure, HttpOnly, SameSite cookie sent only over HTTPS |
| V-222578 | ASD | Destroy sessions on logout | Appears met | Server-side session ID cleared on logout and timeout |
| V-222585 | ASD | Fail securely | To confirm | Failures return to login or a generic error, no stack traces |
| V-222588 | ASD | Protect stored data from modification | To confirm | AES-256-GCM with the record ID bound in as associated data |
| V-222589 | ASD | Cryptography for stored DoW information | Not applicable | The system holds no DoW information |
| V-222596 | ASD | Protect transmitted information | To confirm | TLS on all connections including SMTP (confirmed by Nmap) |
| V-222601 | ASD | No sensitive information in hidden fields | Appears met | The only hidden field is the 2FA method choice |
| V-222602 | ASD | Protect from cross-site scripting | Appears met | Jinja auto-escaping, no `\|safe` |
| V-222604 | ASD | Protect from command injection | Appears met | No shell, subprocess or eval |
| V-222607 | ASD | Not vulnerable to SQL injection | Appears met | No SQL; the app uses CouchDB |
| V-222609 | ASD | Handle input safely | Appears met | Allow-list validation, date checks, 16 KB request limit |
| V-222612 | ASD | Not vulnerable to overflow attacks | Appears met | Python application code |
| V-222642 | ASD | No embedded authentication data | To confirm | No keys or secrets in code or images; mounted read-only at run time |
| V-222643 | ASD | Classification markings | To confirm | Internal tool with no classified data |
| V-222658 | ASD | All products supported | To confirm | Python 3.13, maintained couchdb3 library, current NGINX and CouchDB |
| V-222659 | ASD | Decommission unsupported applications | To confirm | Support and retirement process to be documented |
| V-222662 | ASD | Change default passwords | To confirm | No default accounts; all credentials set in `.env` |
| V-222399 | ASD | WS-Security message timestamps | Not applicable | No WS-Security used |
| V-222400 | ASD | Verify WS-Security / SAML validity periods | Not applicable | No WS-Security or SAML used |
| V-222403 | ASD | SAML SubjectConfirmation NotOnOrAfter | Not applicable | No SAML used |
| V-222404 | ASD | SAML Conditions time limits | Not applicable | No SAML used |
| V-222550 | ASD | Validate certificate path for PKI login | Not applicable | No certificate-based login |
| V-222551 | ASD | Protect private key for PKI login | Not applicable | No certificate-based login |
| V-222608 | ASD | Not vulnerable to XML attacks | Not applicable | No XML processing |
| V-222620 | ASD | Separate web server segment in DoW DMZ | Not applicable | Not deployed in a DoW DMZ |
| V-206387 | Web SRG | Encrypt passwords in transit | To confirm | HTTPS on every connection |
| V-206390 | Web SRG | Approved crypto modules for stored data | Not applicable* | AES-256-GCM used, but not a FIPS-validated module (accepted limitation) |
| V-206399 | Web SRG | Unique session IDs from a FIPS-approved generator | Not applicable* | Random IDs from OpenSSL's CTR_DRBG, but not a validated module (accepted limitation) |
| V-206431 | Web SRG | Encrypt stored user IDs and passwords | To confirm | Usernames HMAC'd as document IDs and encrypted with the password hash |
| V-206434 | Web SRG | Use TLS to protect data in transit | To confirm | TLS 1.2/1.3 with NIST SP 800-52 ciphers (confirmed by Nmap) |
| V-279029 | Web SRG | Supported web server version | To confirm | Current nginx:alpine and Gunicorn, upgraded at build |

*V-206390 and V-206399 are recorded as Not Applicable on our tracker, but more precisely they are **accepted limitations**: the algorithms used are FIPS-approved but are not run inside a FIPS-validated module. See the Evaluation section.

</details>

## Evaluation
**TO DO: Before and after summary, newly introduced issues, accepted risks and timelines**
