# Run and test the Shop API

- Start the server from the top folder: `python -m src.server`.
  Started from inside `src`, the imports fail.
- Run every test: `python -m pytest`. One file: `python -m pytest tests/test_orders.py`.
- The timeout for calls to other services is `REQUEST_TIMEOUT` in `src/server.py`, in seconds.
- The tests need no network. A test that opens a real address is a mistake.
