PYTHON ?= .venv/bin/python
PM2 ?= $(CURDIR)/demo/node_modules/pm2/bin/pm2

.PHONY: demo demo-shared
demo:
	@test -x "$(PM2)" || npm ci --prefix demo --ignore-scripts
	PYTHONPATH=src "$(PYTHON)" scripts/run_demo.py --pm2 "$(PM2)" --out demo/evidence

demo-shared:
	@test -x "$(PM2)" || npm ci --prefix demo --ignore-scripts
	PYTHONPATH=src "$(PYTHON)" scripts/run_demo.py --pm2 "$(PM2)" --shared --out demo/shared-evidence
