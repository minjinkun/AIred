.PHONY: test doctor install-tools install-browser

PYTHON ?= python3

test:
	PYTHONPATH=src $(PYTHON) -m unittest discover -s tests -v

doctor:
	PYTHONPATH=src $(PYTHON) -m offensive_agent doctor

install-tools:
	./scripts/install-tools.sh

install-browser:
	$(PYTHON) -m pip install -e '.[browser]'
	$(PYTHON) -m playwright install --with-deps --no-shell chromium
