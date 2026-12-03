.PHONY: install demo ui test lint format measure docker

install:
	python -m pip install -r requirements-dev.txt
	pre-commit install

demo:
	python demo.py

ui:
	streamlit run app.py

test:
	pytest --cov --cov-report=term-missing

lint:
	ruff check .
	black --check .
	mypy

format:
	ruff check --fix .
	black .

measure:
	python scripts/measure.py

docker:
	docker build -t inboxverdict .
