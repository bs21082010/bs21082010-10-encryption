.PHONY: run test lint clean

run:
	python3 crypto_demo.py

test:
	python3 crypto_demo.py

lint:
	@python3 -m py_compile *.py 2>/dev/null || true

clean:
	rm -rf __pycache__ *.pyc *.bin
