.PHONY: test doctor install-tools

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

doctor:
	PYTHONPATH=src python3 -m offensive_agent doctor

install-tools:
	./scripts/install-tools.sh
