.PHONY: test demo docker-build compose-up compose-down check-config

PYTHON ?= python3
export PYTHONPATH := $(CURDIR)$(if $(PYTHONPATH),:$(PYTHONPATH))

test:
	$(PYTHON) examples/verify_offline.py

demo:
	$(PYTHON) examples/run_demo.py

check-config:
	$(PYTHON) -m app --check-config

docker-build:
	docker compose build

compose-up:
	docker compose up --build -d
	docker compose ps

compose-down:
	docker compose down
