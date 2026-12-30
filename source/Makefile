PYTHON ?= python

.PHONY: install test test-fast lint typecheck compile run health clean

install:
	$(PYTHON) -m pip install -r requirements.txt

test:
	$(PYTHON) -m pytest -q

test-fast:
	$(PYTHON) -m pytest tests/api tests/dashboard tests/pipeline -q

lint:
	ruff check app tests terminal

typecheck:
	mypy app

compile:
	$(PYTHON) -m compileall -q app terminal
	$(PYTHON) -m py_compile manage.py

run:
	./scripts/runtime/start_backend.sh

health:
	curl -fsS http://localhost:5000/health/ready | $(PYTHON) -m json.tool

clean:
	find app terminal tests -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache .mypy_cache .ruff_cache

# --- Demonstration controls: explicit evidence, no guaranteed outcomes -------
SEMI_PYTHON := $(CURDIR)/venv/bin/python
SEMI_CONTROL := $(CURDIR)/scripts/runtime/semi_control.py
.PHONY: semi-up semi-down semi-status semi-help semi-watch semi-reset semi-all semi-one semi-pair semi-fast semi-chip001 semi-chip002 semi-chip003 semi-chip004 semi-chip005 semi-chip006 semi-chip007 semi-chip008 semi-backup semi-restore-check semi-incidents semi-incident

semi-up:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" up
semi-down:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" down
semi-status:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" status
semi-watch:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" watch
semi-all:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" background --all --quiet-mint
semi-one semi-chip001:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_01_good.json --quiet-mint --execution-only
semi-chip002:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_02_trojan.json --quiet-mint --execution-only
semi-chip003:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_03_puf_unstable.json --quiet-mint --execution-only
semi-chip004:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_04_supplychain_tampered.json --quiet-mint --execution-only
semi-chip005:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_05_highrisk_supplier.json --quiet-mint --execution-only
semi-chip006:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_06_counterfeit.json --quiet-mint --execution-only
semi-chip007:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_07_sanctioned_manufacturer.json --quiet-mint --execution-only
semi-chip008:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_08_fake_provenance.json --quiet-mint --execution-only
semi-pair:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run chip_01_good.json chip_02_trojan.json --quiet-mint
semi-fast:
	@"$(SEMI_PYTHON)" -B "$(SEMI_CONTROL)" run --all --workers 3 --quiet-mint
semi-reset:
	@echo 'REFUSED: reset deletes historical evidence. A verified backup and separately approved recovery procedure are required.' >&2
	@exit 2
semi-help:
	@echo 'SemiSecure controls (updated; outcomes depend on evidence and live readiness)'
	@echo 'semi-status    read-only sockets and native readiness; an open port is not readiness'
	@echo 'semi-up        controlled existing-network startup; refuses missing state, low disk or verification failure'
	@echo 'semi-down      pause both app writers, stop owned Anvil and selected Fabric; refuses active scans'
	@echo 'Single-chip targets report execution separately from independent validation.'
	@echo 'semi-chip001   run good-chip fixture (execution only, no independent validation)'
	@echo 'semi-chip002   run Trojan fixture; observed decision is authoritative'
	@echo 'semi-chip003   run weak-PUF fixture; fixture gate is not a physical hardware test'
	@echo 'semi-chip004   run tamper fixture; verify scenario-specific evidence'
	@echo 'semi-chip005   run supplier-risk fixture'
	@echo 'semi-chip006   run counterfeit fixture; detection is not established by its name'
	@echo 'semi-chip007   run sanctioned fixture; do not assume manual review'
	@echo 'semi-chip008   run provenance fixture; verify scenario-specific evidence'
	@echo 'semi-one       alias for semi-chip001; semi-pair runs fixtures001 and002'
	@echo 'semi-all       background sequential batch; semi-fast uses three workers'
	@echo 'semi-watch     follow .semi-control/demo.log; Ctrl+C exits the viewer only'
	@echo 'semi-reset     disabled: historical scan/ledger data must be preserved'
	@echo 'Chip commands mint simulation evidence and write scans/possibly ledgers. Obtain the live-run approval first.'
	@echo 'The isolated exam launcher does not populate this live dashboard. Exam/production readiness remains separate.'

semi-backup:
	./scripts/maintenance/backup_restore.sh backup

semi-restore-check:
	./scripts/maintenance/backup_restore.sh verify

semi-incidents:
	"$(SEMI_PYTHON)" scripts/incident.py list

semi-incident:
	@test -n "$(SCAN)" || { echo "usage: make semi-incident SCAN=<scan_id>"; exit 2; }
	"$(SEMI_PYTHON)" scripts/incident.py open $(SCAN)

.PHONY: test-release
test-release:
	$(PYTHON) -B tools/check_source.py
	$(PYTHON) -m pip check
	node --check app/dashboard/static/js/dashboard.js
	node --check app/dashboard/static/js/system_health.js
	$(PYTHON) -B scripts/testing/run_isolated_suite.py -- -q \
		tests/unit/test_incoming_provenance.py \
		tests/unit/test_ethereum_verifier.py \
		tests/unit/test_exam_launcher.py \
		tests/dashboard/test_display_evidence.py \
		tests/unit/dashboard \
		tests/dashboard/test_complete_dashboard_suite.py \
		tests/dashboard/test_observed_decisions.py \
		tests/unit/test_hash_chain.py \
		tests/unit/test_itar_evaluator.py \
		tests/static \
		tests/unit/test_complete_core_units.py \
		tests/unit/test_phase3_stage_result.py \
		tests/unit/test_hardware_status_route.py \
		tests/security/test_secret_redaction.py \
		tests/unit/test_anvil_storage.py \
		tests/unit/test_event_store.py \
		tests/unit/test_schema_validation.py \
		tests/unit/test_exam_startup.py \
		tests/unit/test_simulation_security_gate.py \
		tests/unit/test_phase3_compliance_corrections.py \
		tests/unit/test_snapshots.py \
		tests/unit/test_indexes.py
