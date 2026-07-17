.PHONY: install test run-local-pipeline run-experiments summarize-experiments demo clean-outputs

install:
	python -m pip install -e .

test:
	python -m pytest

run-local-pipeline:
	soc-llm run-local-pipeline

run-experiments:
	soc-llm run-experiment-cases

summarize-experiments:
	soc-llm summarize-experiments

demo: test run-experiments summarize-experiments
	cat outputs/experiments/summary.md

clean-outputs:
	mkdir -p outputs
	find outputs -mindepth 1 -maxdepth 1 ! -name .gitkeep -exec rm -rf {} +
