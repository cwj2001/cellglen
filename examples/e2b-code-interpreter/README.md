# Stateful E2B code cells

Use Python 3.11+ and a CellGlen profile with the new `code-interpreter` template and authenticated HTTP port 49999. A fresh `cellglen up --preset code-interpreter` configures both. Never publish that port anonymously.

From this directory, in a virtual environment:

```sh
python -m pip install e2b==2.55.0 e2b-code-interpreter==2.10.3
eval "$(cellglen env)"
python run.py --offline-model
```

The first cell stores three measurements; the second prints their mean, `21.0`. Try `python run.py --code 'max(measurements)'` for a different second cell. No model provider is involved. Both commands use a **real sandbox**, remove the code context, then delete that sandbox. `cellglen env` emits your API key; disable tracing and never log it.

For loopback only, run `python -B -m unittest discover -s . -p 'test_*.py'`. This executes fixed cells locally using the template server and, with the packages installed, runs the SDK against local endpoints. No KVM, deployment, or credentials are needed.
