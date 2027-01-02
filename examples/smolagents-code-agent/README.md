# smolagents CodeAgent with a CellGlen executor

Use Python 3.11+ and **CellGlen v0.9.9+** for both `cellglen env` and the `code-interpreter` guest service. Point your profile at a fresh `cellglen up --preset code-interpreter` installation or equivalent. Keep HTTP port 49999 authenticated. In this directory with a virtual environment active:

```sh
python -m pip install smolagents==1.26.2 e2b==2.55.0 e2b-code-interpreter==2.10.3
settings=$(cellglen env) &&
  eval "$settings" &&
  python run.py --offline-model
unset settings
```

The deterministic planner sends two actions through the real `CodeAgent` E2B executor. The first computes the sum of squares; the second returns `385` from the same namespace. The executor owns and cleans up a **live sandbox**. `cellglen env` emits the management key; disable tracing and never log its output.

To use hosted inference instead, supply `--model` with a Hugging Face Inference model ID and configure provider access and CA trust on the client. This sends the prompt and observations to the provider. Do not put secrets in either.

`python -B -m unittest discover -s . -p 'test_*.py'` uses loopback only. It exercises the fixed guest action without dependencies and the full offline planner and SDK lifecycle when the packages above are installed.
