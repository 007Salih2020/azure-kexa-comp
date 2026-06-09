PYTHON ?= python3
PORT ?= 8501

.PHONY: install test lint run-ui run-basic run-cis run-orphaned full-run

install:
	$(PYTHON) -m venv venv
	./venv/bin/pip install -r requirements.txt

test:
	$(PYTHON) -m pytest -q

lint:
	$(PYTHON) -m compileall src tests ui.py
	bash -n start.sh

run-ui:
	./start.sh $(PORT)

run-basic:
	$(PYTHON) -m src.main run-basic-scan

run-cis:
	$(PYTHON) -m src.main run-cis-scan

run-orphaned:
	$(PYTHON) -m src.main run-orphaned-scan

full-run:
	$(PYTHON) -m src.main full-run --profile basic
