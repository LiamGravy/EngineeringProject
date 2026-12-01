#!/bin/sh
#Stop the script if any command fails
set -e

#Go to the certs folder (this is your certs folder shared into the container)
cd /certs


#Create CA certificate and key. 
#Lasts one year, uses 3072 bit RSA keys and SHA384 hashing
openssl req -x509 -newkey rsa:3072 -sha384 -nodes -days 365 \
    -keyout ca.key -out ca.crt \
    -subj "/CN=Engineering CA" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

######################
#                    #
#        FLASK       #
#                    #
######################
#Make Flask certificate and key 
openssl req -newkey rsa:3072 -nodes -keyout flask.key -out flask.csr -subj "/CN=flask"

#Make extension file for the certificate to add rules 
printf '%s\n' "subjectAltName=DNS:flask" \
    "basicConstraints=CA:FALSE" \
    "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" \
    "authorityKeyIdentifier=keyid" > flask.ext

#Sign certificate with CA
openssl x509 -req -in flask.csr -sha384 -days 365 -CA ca.crt -CAkey ca.key -CAcreateserial -extfile flask.ext -out flask.crt

######################
#                    #
#      COUCHDB       #
#                    #
######################
openssl req -newkey rsa:3072 -nodes -keyout couchdb.key -out couchdb.csr -subj "/CN=couchdb"

printf '%s\n' "subjectAltName=DNS:couchdb" \
    "basicConstraints=CA:FALSE" \
    "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" \
    "authorityKeyIdentifier=keyid" > couchdb.ext

openssl x509 -req -in couchdb.csr -sha384 -days 365 -CA ca.crt -CAkey ca.key -CAcreateserial -extfile couchdb.ext -out couchdb.crt


######################
#                    #
#        NGINX       #
#                    #
######################
openssl req -newkey rsa:3072 -nodes -keyout nginx.key -out nginx.csr -subj "/CN=localhost"

printf '%s\n' "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    "basicConstraints=CA:FALSE" \
    "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" \
    "authorityKeyIdentifier=keyid" > nginx.ext

openssl x509 -req -in nginx.csr -sha384 -days 365 -CA ca.crt -CAkey ca.key -CAcreateserial -extfile nginx.ext -out nginx.crt


#Delete the files we only needed to make the certificate
rm flask.csr flask.ext couchdb.csr couchdb.ext nginx.csr nginx.ext

#CouchDB runs as user 5984 inside its container so it needs to own its key to read it
chown 5984:5984 couchdb.key

#Flask runs as user 1001 inside its container so it needs to own its key to read it
chown 1001:1001 flask.key
chmod 640 flask.key

#Nginx runs as user 101 inside its container so it needs to own its key to read it
chown 101:101 nginx.key
chmod 640 nginx.key

#Check the certificates were signed properly
openssl verify -x509_strict -CAfile ca.crt flask.crt couchdb.crt nginx.crt
