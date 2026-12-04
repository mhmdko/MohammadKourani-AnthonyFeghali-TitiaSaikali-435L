PYTHON ?= python
PYB ?= pyb
ROOT := ../../..

.PHONY: install build test clean package
install:
	$(PYTHON) -m pip install -r $(ROOT)/requirements-dev.txt

build:
	$(PYB) --no-venvs compile_service

test:
	$(PYTHON) -m pytest $(ROOT)/tests/test_vulnerabilities.py --rootdir=$(ROOT) $(PYTEST_ARGS)

package:
	$(PYB) --no-venvs package_service

clean:
	$(PYTHON) -c "from pathlib import Path; from shutil import rmtree; p = Path('target'); rmtree(p) if p.is_dir() else None"
