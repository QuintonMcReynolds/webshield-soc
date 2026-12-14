.PHONY: install test lint demo lab-up lab-attack lab-down clean

install:
	pip install -r requirements-dev.txt

test:
	pytest -q

lint:
	ruff check .

demo:            ## simulate -> detect -> respond (dry run)
	python -m webshield simulate -o data/sample_access.log
	python -m webshield run -i data/sample_access.log

lab-up:
	docker compose -f lab/docker-compose.yml up -d

lab-attack:
	./lab/attack.sh

lab-down:
	docker compose -f lab/docker-compose.yml down

clean:
	rm -rf output .pytest_cache **/__pycache__
