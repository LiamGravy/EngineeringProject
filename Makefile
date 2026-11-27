build:
	docker compose build

up:
	docker compose up -d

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