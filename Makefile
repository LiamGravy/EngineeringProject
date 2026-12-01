.PHONY: build up start stop restart logs ps clean certs log-volume
build:
	docker compose build

start: build up

stop:
	docker compose down 

restart: stop start

logs:
	docker compose logs -f

ps:
	docker compose ps

clean:
	docker compose down 

#Makes the CA, Flask and CouchDB certificates using a temporary Alpine container
#Running it again makes a brand new CA and replaces the old files
certs:
	docker run --rm -v "$(CURDIR)/certs:/certs" -v "$(CURDIR)/make-certs.sh:/make-certs.sh:ro" alpine sh -c "apk add --no-cache openssl && tr -d '\r' < /make-certs.sh | sh"

log-volume:
	docker volume create app_logs

up: log-volume couch-volume
	docker compose up -d

couch-volume:
	docker volume create app_credentials