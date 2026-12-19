"""CellGlen's persistent Python worker. Only the standard library is required."""

import ast
import base64
import io
import json
import os
import signal
import sys
import traceback


if "--warmup" in sys.argv:
    for package in ("numpy", "pandas", "matplotlib", "PIL"):
        try:
            __import__(package)
        except Exception:
            pass
    sys.exit(0)

# Keep the protocol descriptors private and non-inheritable. Even native writes,
# subprocesses, sys.__stdout__ and input() must not share the command stream.
proto_out = os.fdopen(os.dup(1), "w", encoding="utf-8", buffering=1)
commands = os.fdopen(os.dup(0), "r", encoding="utf-8")
with open(os.devnull, "r+b") as null:
    for fd in (0, 1, 2):
        os.dup2(null.fileno(), fd)

encoder = json.JSONEncoder(allow_nan=False, separators=(",", ":"))


def emit(frame):
    proto_out.write("\x1eCELLGLEN_CI:" + encoder.encode(frame) + "\n")


emit({"type": "ready", "pid": os.getpid(), "python": sys.version.split()[0]})


class _CellTimeoutError(TimeoutError):
    pass


class Capture(io.TextIOBase):
    def __init__(self, limit):
        self.limit = limit
        self.data = bytearray()
        self.truncated = False

    @property
    def encoding(self):
        return "utf-8"

    def writable(self):
        return True

    def write(self, text):
        room = self.limit - len(self.data)
        if len(text) > room:
            self.truncated = True
        if room:
            # Slice before encoding: even one very large write needs bounded space.
            raw = text[:room].encode("utf-8", "replace")
            if len(raw) > room:
                self.truncated = True
            self.data.extend(raw[:room])
        return len(text)

    def lines(self):
        return self.data.decode("utf-8", "ignore").splitlines()


MIME = {
    "text": "text/plain", "html": "text/html", "markdown": "text/markdown",
    "svg": "image/svg+xml", "png": "image/png", "jpeg": "image/jpeg",
    "json": "application/json",
}
MAX_RESULTS = 4 << 20


class _TooLarge(Exception):
    pass


def bounded_json(value, budget):
    # iterencode also bounds containers with many references to the same object.
    buf = io.StringIO()
    for chunk in encoder.iterencode(value):
        budget -= len(chunk)  # ensure_ascii makes this a byte count
        if budget < 0:
            raise _TooLarge()
        buf.write(chunk)
    return buf.getvalue()


def extract_result(obj, is_main):
    data = {}
    result = {"isMainResult": is_main, "data": data}
    if isinstance(obj, (str, bytes, list, dict)) and len(obj) > MAX_RESULTS:
        raise _TooLarge()
    # A short list can reference the same large string thousands of times.
    # Check its expanded size incrementally before repr allocates a single string.
    plain_json = None
    if isinstance(obj, (list, dict)):
        try:
            bounded_json(obj, MAX_RESULTS)
            plain_json = obj
        except (TypeError, ValueError, RecursionError):
            pass
    for key, mime in MIME.items():
        try:
            method = getattr(obj, "_repr_" + key + "_", None)
            value = method() if callable(method) else None
            if key == "text" and value is None:
                value = repr(obj)
            if key == "json":
                if value is None:
                    value = plain_json
                else:
                    # Reject non-finite numbers, cycles and non-JSON values without
                    # losing the other representations of this result.
                    bounded_json(value, MAX_RESULTS)
            elif key in ("png", "jpeg") and isinstance(value, bytes):
                if len(value) > MAX_RESULTS:
                    raise _TooLarge()
                value = base64.b64encode(value).decode("ascii")
            elif value is not None and not isinstance(value, str):
                continue
            if value is not None:
                if isinstance(value, str) and len(value) > MAX_RESULTS:
                    raise _TooLarge()
                result[key] = data[mime] = value
        except (_CellTimeoutError, _TooLarge):
            raise
        except Exception:
            continue
    return result


class Outputs:
    def __init__(self):
        self.remaining = MAX_RESULTS
        self.results = []
        self.truncated = False

    def add(self, result):
        encoded = bounded_json(result, self.remaining)
        self.remaining -= len(encoded) + 1
        # Freeze mutable display values at display time, not at the end of a cell.
        self.results.append(json.loads(encoded))

    def display(self, obj, main=False):
        if not self.truncated:
            try:
                self.add(extract_result(obj, main))
            except _TooLarge:
                self.truncated = True

    def figures(self):
        plt = sys.modules.get("matplotlib.pyplot")
        if plt is None:
            return
        try:
            for number in plt.get_fignums():
                try:
                    if not self.truncated:
                        buf = io.BytesIO()
                        plt.figure(number).savefig(buf, format="png")
                        png = base64.b64encode(buf.getbuffer()).decode("ascii")
                        self.add({"png": png, "data": {MIME["png"]: png}, "isMainResult": False})
                except _TooLarge:
                    self.truncated = True
                finally:
                    plt.close(number)
        except _CellTimeoutError:
            raise
        except Exception:
            pass


def display(obj):
    outputs.display(obj)


ns = {"__name__": "__main__", "__doc__": None, "display": display}


def run(code):
    tree = ast.parse(code, filename="<cell>", mode="exec")
    last = None
    if tree.body and isinstance(tree.body[-1], ast.Expr) and not code.rstrip().endswith(";"):
        last = tree.body.pop()
    exec(compile(tree, "<cell>", "exec"), ns)
    if last is not None:
        value = eval(compile(ast.Expression(last.value), "<cell>", "eval"), ns)
        if value is not None:
            ns["_"] = value
            outputs.display(value, main=True)


def failure(exc):
    name = "TimeoutError" if isinstance(exc, _CellTimeoutError) else type(exc).__name__
    try:
        value = str(exc)
        trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__, limit=32))
    except BaseException:
        value = trace = name
    return {"name": name[:256], "value": value[:16384], "traceback": trace[:65536]}


def execute(req):
    global outputs
    outputs = Outputs()
    limit = req.get("maxOutputBytes", 1 << 20)
    stdout, stderr = Capture(limit), Capture(limit)
    env = req.get("envVars") or {}
    previous = {k: os.environ.get(k) for k in env}
    timeout = req.get("timeoutMs", 30000)
    error = None

    def interrupt(signum, frame):
        raise _CellTimeoutError("execution timed out after %dms" % timeout)

    old_handler = signal.signal(signal.SIGALRM, interrupt)
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = stdout, stderr
    try:
        os.environ.update(env)
        signal.setitimer(signal.ITIMER_REAL, timeout / 1000.0)
        try:
            try:
                run(req["code"])
            finally:
                outputs.figures()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    except BaseException as exc:
        error = failure(exc)
    finally:
        signal.signal(signal.SIGALRM, old_handler)
        sys.stdout, sys.stderr = old_out, old_err
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    return {"results": outputs.results, "error": error,
            "logs": {"stdout": stdout.lines(), "stderr": stderr.lines()},
            "truncated": stdout.truncated or stderr.truncated or outputs.truncated}


for line in commands:
    req = json.loads(line)
    if req["op"] == "shutdown":
        break
    try:
        emit({"type": "result", "id": req["id"], **execute(req)})
    except BaseException as exc:
        emit({"type": "result", "id": req["id"], "error": failure(exc),
              "results": [], "logs": {"stdout": [], "stderr": []}})
