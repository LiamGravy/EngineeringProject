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

This is not the result we want, it allows anyone to be admin and rotate the credentials.

##### How did we fix it?
We fixed the issue, by removing X-Admin altogether. Instead we swapped to a session cookie. You get a session cookie based on the use you are logged in as, if you are a user that has permission you are allowed to access the pages. Otherwise it just redirects you back to login. We use a secret key, so you can't just fake a session cookie to gain access.

#####
Finished Application
When we finished the application, we ran the same commands as above

![Curl Tests on Finished](/Images/curlfinishedboth.png)

As you can see in both instances it redirects us back to the login page, which is the result we want.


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


### AI assisted STIG Assessment

# CAT I Summary: Application Security & Development STIG, Web Server SRG and Database SRG

**System:** Credential Rotation Tracker (Flask/Gunicorn · NGINX · CouchDB · Docker Compose) · commit `329e5c2`  
**Benchmarks:** ASD STIG V6R5 (30 Sep 2026) · Web Server SRG V4R5 (01 Jul 2026) · Database SRG V4R6 (30 Sep 2026)  
**Method:** static review of code and configuration, 8 Dec 2026, updated 9 Dec 2026 after the network fix. Full detail is in `STIG_Assessment.md`.

## At a glance

| Benchmark | CAT I rules | ✅ Met | 🟡 Partial | ❌ Not met | 🔵 Accepted | ➖ N/A | 📋 Process |
|---|--:|--:|--:|--:|--:|--:|--:|
| ASD STIG | 34 | 21 | 3 | 0 | 1 | 8 | 1 |
| Web Server SRG | 6 | 5 | 0 | 0 | 1 | 0 | 0 |
| Database SRG | 11* | 6 | 3 | 0 | 2 | 0 | 0 |

\*The CAT I rules relevant to CouchDB.

![CAT I status](Images/cat1_status.png)

Of the applicable, non-accepted CAT I rules, **21 of 24 (ASD)**, **5 of 5 (Web Server)** and **6 of 9 (Database)** are met. **6 CAT I items are open.** All of them can be fixed with code or configuration changes and need no purchases.

## Open CAT I items

| # | Benchmark | Rule | Requirement | Status | Fix effort |
|--:|---|---|---|---|---|
| 1 | ASD STIG | V-222432 | Lock after 3 failed logons in 15 min | 🟡 Partial | 1–2 days |
| 2 | ASD STIG | V-222522 | Uniquely identify and authenticate users | 🟡 Partial | Rename: minutes · multi-user: 1–2 days |
| 3 | ASD STIG | V-222642 | No embedded authentication data | 🟡 Partial | 1 day |
| 4 | Database SRG | V-206557 | Transmit only encrypted passwords | 🟡 Partial | 1 day |
| 5 | Database SRG | V-206555 | Password complexity and lifetime | 🟡 Partial | < 1 hour |
| 6 | Database SRG | V-206559 | Authorised access to PKI private keys | 🟡 Partial | < 1 hour |

**1. V-222432: Lock after 3 failed logons in 15 min** (🟡 Partial)  
*Issue:* Lockout counter is an unguarded read-modify-write; parallel logins get more than 3 guesses and unhandled CouchDB 409 conflicts return 500s.  
*Fix:* Count the attempt *before* verifying the password, retry saves on `ConflictError`, and hold a per-user lock (see F-01 in the full report). Confirm with ~10 parallel bad logins.

**2. V-222522: Uniquely identify and authenticate users** (🟡 Partial)  
*Issue:* Only one bootstrap account can exist, and it uses a well-known default name, so multiple operators would share it.  
*Fix:* Rename the app and CouchDB admins to non-default names now; add an admin-only create-user path so each operator has their own account and MFA.

**3. V-222642: No embedded authentication data** (🟡 Partial)  
*Issue:* No secrets in source or git history, but `.env` holds plaintext passwords and `env_file: .env` puts all of them, including the admin and SMTP passwords, in Flask's environment.  
*Fix:* Use per-service Compose `secrets:` read from `/run/secrets`, pass Flask only what it needs, bootstrap the admin from a PBKDF2 hash, optionally encrypt the files with sops + age.

**4. V-206557: Transmit only encrypted passwords** (🟡 Partial)  
*Issue:* The app uses TLS on 6984, but CouchDB's plain HTTP listener on 5984 still accepts Basic auth in cleartext. Since 9 Dec only Flask can reach it.  
*Fix:* Bind CouchDB to `127.0.0.1` and terminate TLS in a sidecar sharing its network namespace (CouchDB can't turn 5984 off on its own).

**5. V-206555: Password complexity and lifetime** (🟡 Partial)  
*Issue:* CouchDB enforces no complexity or lifetime. The admin password was strengthened on 9 Dec (all four character classes), but the app account password (`COUCHDB_PASSWORD2`) still has no special character.  
*Fix:* Give the app account a password with a special character (update it in CouchDB and `.env`), and document a rotation schedule (CouchDB can't enforce it).

**6. V-206559: Authorised access to PKI private keys** (🟡 Partial)  
*Issue:* couchdb.key's file mode is never set, and the CA private key is unencrypted (`-nodes`) beside the deployment.  
*Fix:* `chmod 600` all service keys, passphrase-protect the CA key and move it off the deployment host once certificates are issued.

**Web Server SRG:** no open CAT I items. All 5 applicable rules are met (TLS on every hop, encrypted passwords and stored credentials, a random 256-bit session ID, supported NGINX); the sixth, FIPS-validated modules, is an accepted risk.

**Suggested order:** V-206555 / V-206559 / V-222522 rename (minutes each) → V-206557 → V-222642 → V-222432.

**Fixed since the first assessment (9 Dec):** V-222620, web server on a separate segment from the app and DB. The Compose file now uses a `frontend` network (nginx, flask) and an `internal: true` `backend` network (flask, couchdb), which also moved Database SRG V-206564 to Met.

## Accepted CAT I risks

| Rule | Requirement | Why accepted | Compensating control |
|---|---|---|---|
| V-222555 | Authenticate to cryptographic modules per policy | Validated crypto modules cost money | FIPS-approved algorithms only (AES-256-GCM, PBKDF2-SHA256, HMAC-SHA256) |
| V-206390 | FIPS modules for stored data | Validated crypto modules cost money | AES-256-GCM encryption of stored data with an approved algorithm |
| V-206520 | Integrate with organisation account management | Needs enterprise identity infrastructure | Local accounts with least privilege; app account is member-only |
| V-206562 | FIPS-validated crypto modules | Validated crypto modules cost money | As above |

## All ASD STIG CAT I rules (34)
<details>

<summary>Table of Application Security and Development STIG rules </summary>
| Rule | ID | Requirement | Status | Evidence |
|---|---|---|---|---|
| V-222399 | APSC-DV-000190 | WS-Security timestamps | ➖ Not applicable | No SOAP / WS-Security / SAML |
| V-222400 | APSC-DV-000200 | Verify WS-Security/SAML validity periods | ➖ Not applicable | No SOAP / WS-Security / SAML |
| V-222403 | APSC-DV-000230 | SAML NotOnOrAfter on SubjectConfirmation | ➖ Not applicable | No SOAP / WS-Security / SAML |
| V-222404 | APSC-DV-000240 | SAML NotBefore/NotOnOrAfter or OneTimeUse | ➖ Not applicable | No SOAP / WS-Security / SAML |
| V-222425 | APSC-DV-000460 | Enforce approved authorizations | ✅ Met | Every admin route requires an authenticated session (web_app.py:162, 179, 190, 201); `before_request` re-validates the server-side ID (web_app.py:140-155) |
| V-222430 | APSC-DV-000510 | Run without excessive account permissions | ✅ Met | Flask (uid 1001), NGINX (nginx) and CouchDB (5984) run non-root; CouchDB app account is member-only |
| V-222432 | APSC-DV-000530 | Lock after 3 failed logons in 15 min | 🟡 Partial | 3-strike, 15-min lock is implemented (database.py:218-236), but the counter is an unguarded read-modify-write, so parallel requests can fit more than 3 guesses into a window |
| V-222522 | APSC-DV-001540 | Uniquely identify and authenticate users | 🟡 Partial | Login is per account, but the app can only provision one bootstrap account with a default-style name, so several operators would have to share it |
| V-222536 | APSC-DV-001680 | Minimum 15-character password | ✅ Met | Passwords of 15 characters or fewer are rejected (database.py:55) |
| V-222542 | APSC-DV-001740 | Store only cryptographic representations of passwords | ✅ Met | PBKDF2-SHA256, 600,000 iterations, salted (database.py:63), inside an AES-GCM record |
| V-222543 | APSC-DV-001750 | Transmit only encrypted passwords | ✅ Met | HTTPS to NGINX, TLS to Gunicorn and CouchDB |
| V-222550 | APSC-DV-001810 | Certification path validation (PKI auth) | ➖ Not applicable | No PKI-based user authentication |
| V-222551 | APSC-DV-001820 | Authorised access to private keys (PKI auth) | ➖ Not applicable | No PKI-based user authentication (server keys covered by Web SRG V-206389) |
| V-222554 | APSC-DV-001850 | Obscure password entry | ✅ Met | `type="password"`, show-password toggle disabled (login.html:43) |
| V-222555 | APSC-DV-001860 | Authenticate to cryptographic modules per policy | 🔵 Accepted risk | Non-validated OpenSSL builds (accepted) |
| V-222577 | APSC-DV-002230 | Do not expose session IDs | ✅ Met | Cookie only, TLS-only, HttpOnly, never logged or put in URLs |
| V-222578 | APSC-DV-002240 | Destroy session ID at logoff / browser close | ✅ Met | Server-side ID nulled and cookie cleared (web_app.py:251-254); non-persistent cookie |
| V-222585 | APSC-DV-002310 | Fail to a secure state | ✅ Met | DB connection failure aborts start-up (database.py:41-45); decrypt/DB errors give 500s, never access |
| V-222588 | APSC-DV-002340 | Prevent unauthorised modification at rest | ✅ Met | GCM tag with the document ID as associated data |
| V-222589 | APSC-DV-002350 | Appropriate cryptography for stored data | ✅ Met | AES-256-GCM, 256-bit key, random 96-bit nonces |
| V-222596 | APSC-DV-002440 | Protect transmitted information | ✅ Met | TLS on every hop (NGINX, Gunicorn, CouchDB) |
| V-222601 | APSC-DV-002485 | No sensitive data in hidden fields | ✅ Met | Only the 2FA method name is hidden (2fa.html:55) |
| V-222602 | APSC-DV-002490 | Protect against XSS | ✅ Met | Jinja2 autoescaping; strict name regex; no `safe` filter (CSP still recommended) |
| V-222604 | APSC-DV-002510 | Protect against command injection | ✅ Met | No shell or OS calls |
| V-222607 | APSC-DV-002540 | No SQL injection | ✅ Met | No SQL; CouchDB keys are HMAC digests |
| V-222608 | APSC-DV-002550 | No XML attacks | ➖ Not applicable | No XML |
| V-222609 | APSC-DV-002560 | No input-handling vulnerabilities | ✅ Met | No unsafe deserialisation; only authenticated-decrypted JSON is parsed |
| V-222612 | APSC-DV-002590 | No overflow attacks | ✅ Met | Memory-safe runtime; 16 KB request cap |
| V-222620 | APSC-DV-002890 | Web server on a separate segment from app and DB | ✅ Met | Fixed 9 Dec: `frontend` (nginx, flask) and `internal: true` `backend` (flask, couchdb) networks |
| V-222642 | APSC-DV-003110 | No embedded authentication data | 🟡 Partial | No secrets in source or in git history (87 commits checked), but passwords sit in plaintext in `.env`, and the whole file, including the app-admin and SMTP passwords, is loaded into the Flask container's environment for its lifetime (docker-compose.yml:3-4) |
| V-222643 | APSC-DV-003120 | Mark sensitive or classified output | ➖ Not applicable | No marking requirement defined |
| V-222658 | APSC-DV-003240 | Supported products only | ✅ Met | Python 3.13, CouchDB 3.5.3, current NGINX and Flask |
| V-222659 | APSC-DV-003250 | Decommission when unsupported | 📋 Process / docs | Process |
| V-222662 | APSC-DV-003280 | Change default passwords | ✅ Met | All passwords come from `.env`; CouchDB admin is supplied as a PBKDF2 hash |
</details>

## All Web Server SRG CAT I rules (6)

<details>

<summary>Table of Web Server SRG rules </summary>

| Rule | ID | Requirement | Status | Evidence |
|---|---|---|---|---|
| V-206387 | SRG-APP-000172-WSR-000104 | Encrypt passwords in transit | ✅ Met | HTTPS only for the login form; port 80 only redirects |
| V-206390 | SRG-APP-000179-WSR-000110 | FIPS modules for stored data | 🔵 Accepted risk | Non-validated modules (accepted) |
| V-206399 | SRG-APP-000224-WSR-000135 | Session IDs from an approved RNG | ✅ Met | OpenSSL DRBG (`ssl.RAND_bytes`); module validation accepted |
| V-206431 | SRG-APP-000429-WSR-000113 | Encrypt stored user IDs and passwords | ✅ Met | Usernames HMAC'd, records AES-GCM encrypted (database.py:48-114) |
| V-206434 | SRG-APP-000439-WSR-000151 | Encrypt transmitted data with TLS | ✅ Met | TLS on every hop |
| V-279029 | SRG-APP-001035-WSR-000340 | Vendor-supported version | ✅ Met | Current `nginx:alpine` |
</details>

## Database SRG CAT I rules (11)

<details>

<summary>Table of Database SRG Cat 1 Rules </summary>


| Rule | ID | Requirement | Status | Evidence |
|---|---|---|---|---|
| V-206556 | SRG-APP-000171-DB-000074 | Store passwords as salted one-way hashes | ✅ Met | CouchDB forced to PBKDF2-SHA256 (couchdb_dockerfile:16-18); admin supplied pre-hashed |
| V-206557 | SRG-APP-000172-DB-000075 | Transmit only encrypted passwords | 🟡 Partial | The app uses TLS on 6984, but the plaintext 5984 listener still accepts Basic auth; since 9 Dec only Flask (back-end network) can reach it |
| V-206521 | SRG-APP-000033-DB-000084 | Enforce approved logical access | ✅ Met | App account is a member of `users` and `credentials` only (couch-setup.sh:61-68) |
| V-206520 | SRG-APP-000023-DB-000001 | Integrate with organisation account management | 🔵 Accepted risk | Needs enterprise identity infrastructure |
| V-206555 | SRG-APP-000164-DB-000401 | Password complexity and lifetime | 🟡 Partial | Updated 9 Dec: CouchDB admin password now has all four character classes (21 chars); the app account password still has no special character, and CouchDB enforces no complexity or lifetime |
| V-206559 | SRG-APP-000176-DB-000068 | Authorised access to PKI private keys | 🟡 Partial | couchdb.key owned by uid 5984 but its mode is never set; CA key unencrypted on the host |
| V-206562 | SRG-APP-000179-DB-000114 | FIPS-validated crypto modules | 🔵 Accepted risk | Erlang/OpenSSL not validated (accepted) |
| V-206570 | SRG-APP-000231-DB-000154 | Protect data at rest | ✅ Met | Application-level AES-256-GCM |
| V-206604 | SRG-APP-000428-DB-000386 | Crypto against modification at rest | ✅ Met | GCM authentication tag |
| V-206605 | SRG-APP-000429-DB-000387 | Crypto against disclosure at rest | ✅ Met | AES-256-GCM |
| V-206545 | SRG-APP-000133-DB-000198 | Restrict the DBMS installation account | ✅ Met | Image-managed; runs as the `couchdb` user |

*Rule titles are paraphrased. Check the exact wording in DISA's STIG Viewer before submitting a checklist.*

 </details> 

## Evaluation
**TO DO: Before and after summary, newly introduced issues, accepted risks and timelines**
