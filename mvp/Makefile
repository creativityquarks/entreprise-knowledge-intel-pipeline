PYTHON ?= python3
VENV := .venv
PYTHON_VENV := $(VENV)/bin/python
PIP := $(VENV)/bin/pip

.PHONY: all help venv install clean test demo-dashboard fetch-demo build-silver-demo build-gold-demo generate fetch build-silver build-gold migrate dashboard env

all: install env dashboard

help:
	@printf '%s\n' 'Available targets:' '  make all              Install everything and open the dashboard' '  make venv             Create .venv' '  make install          Create .venv and install dependencies' '  make test             Run tests' '  make fetch-demo       Import synthetic Bronze fixtures' '  make build-silver-demo Build local/demo Silver DataFrames' '  make build-gold-demo  Build demo Gold' '  make dashboard        Start the Streamlit dashboard' '  make clean            Remove .venv and Python caches'

env:
	@test -f .env || cp .env.example .env

venv:
	@test -x $(PYTHON_VENV) || $(PYTHON) -m venv $(VENV)

install: venv
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt
	$(PIP) install -r apps/dashboard/requirements.txt
	$(PIP) install -e .

clean:
	rm -rf $(VENV)
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	find . -type f -name '*.pyc' -delete

test:
	$(PYTHON_VENV) -m unittest discover -s tests -p 'test_*.py' -v

fetch-demo:
	$(PYTHON_VENV) scripts/fetch_live.py --demo

build-silver-demo:
	$(PYTHON_VENV) -m knowledge_pipeline.silver.build --demo

build-gold-demo:
	MVP_DEMO=1 $(PYTHON_VENV) -m knowledge_pipeline.gold.build --demo

generate:
	$(PYTHON_VENV) scripts/generate_sboms.py

fetch:
	$(PYTHON_VENV) scripts/fetch_live.py --generated

migrate:
	$(PYTHON_VENV) scripts/migrate_schema.py

build-silver:
	$(PYTHON_VENV) -m knowledge_pipeline.silver.build

build-gold:
	MVP_DEMO=0 $(PYTHON_VENV) -m knowledge_pipeline.gold.build

dashboard:
	MVP_DEMO=$${MVP_DEMO:-1} $(PYTHON_VENV) -m streamlit run apps/dashboard/app.py --server.port=8080 --server.address=0.0.0.0
