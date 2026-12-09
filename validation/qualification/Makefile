# Run from the repository root with explicit, private plan and evidence paths.
.PHONY: unit gate-tests required-pg

unit: FAMILY = unit
required-pg: FAMILY = pg
unit required-pg:
	@test -n "$(PLAN)" -a -n "$(RUN_DIR)" || { printf '%s\n' 'PLAN and RUN_DIR are required'; exit 1; }
	python3 -B validation/qualification/run.py --family "$(FAMILY)" --plan "$(PLAN)" --run-dir "$(RUN_DIR)"

gate-tests:
	python3 -B -m unittest discover -s validation/qualification -p 'test_*.py'

