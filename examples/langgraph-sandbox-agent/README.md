# Plan, execute and verify with LangGraph

Use Python 3.11+ and **CellGlen v0.9.9+** for both `cellglen env` and the `code-interpreter` guest service. Keep HTTP port 49999 authenticated (for example, a fresh `cellglen up --preset code-interpreter`). In this directory with a virtual environment active:

```sh
python -m pip install langgraph==1.3.6 e2b==2.55.0 e2b-code-interpreter==2.10.3
settings=$(cellglen env) &&
  eval "$settings" &&
  python run.py --offline-model
unset settings
```

A deterministic planner writes Python to compute the range of four readings. The execution node creates a **live sandbox**, runs the code, then deletes it. A separate graph node verifies the answer, `42`, by sorting the inputs locally. The planner needs no model key. Disable shell tracing: `cellglen env` prints the management API key.

For hosted planning, install `langchain` and your provider integration, configure its credentials and CA trust on the client, and pass `--model provider:model-id` instead. This sends the sample data to the provider. Model output runs only in the sandbox.

`python -B -m unittest discover -s . -p 'test_*.py'` uses loopback only. It exercises the plan and verification with the template server and, with the packages installed, invokes the complete graph against local endpoints.
