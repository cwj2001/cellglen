#!/usr/bin/env python3
"""Python and Bash code execution for the optional interpreter template."""

import ast
import base64
import codecs
import ctypes
import fcntl
import io
import json
import os
import pwd
import re
import select
import selectors
import shlex
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading
import time
import traceback
import uuid
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


PORT = 49999
MAX_CONNECTIONS = 16
MAX_CONTEXTS = 16
MAX_BODY = 4 * 1024 * 1024
MAX_OUTPUT = 4 * 1024 * 1024
MAX_FRAMES = 4096
EXECUTION_TIMEOUT = 300
KEEPALIVE_INTERVAL = 5
IO_TIMEOUT = 5
POLL_INTERVAL = 0.1
SIGNAL_GRACE = 0.1
CHUNK = 16 * 1024
LANGUAGES = ("python", "bash")
SCRIPT = os.path.abspath(__file__)
LENGTH = struct.Struct("!I")
LOG_STREAMS = ("stdout", "stderr")
LOG_FDS = struct.Struct("ii")
BASH_NAME = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]*")
SURROGATE = re.compile("[\ud800-\udfff]")
MIME_FIELDS = {
    "text/plain": "text",
    "text/html": "html",
    "text/markdown": "markdown",
    "image/svg+xml": "svg",
    "image/png": "png",
    "image/jpeg": "jpeg",
    "application/pdf": "pdf",
    "text/latex": "latex",
    "application/json": "json",
    "application/javascript": "javascript",
    "e2b/data": "data",
    "e2b/chart": "chart",
}
OBJECT_FIELDS = {"json", "data", "chart", "extra"}
BINARY_FIELDS = {"png", "jpeg", "pdf"}


class RequestError(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


class ExecutionError(Exception):
    def __init__(self, name, message):
        self.name = name
        super().__init__(message)


class ClientGone(Exception):
    pass


def encode(value):
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).encode("utf-8", "backslashreplace")


def encode_event(event):
    # Some SDKs split NDJSON with str.splitlines(), not just on ASCII LF.
    return (
        encode(event)
        .replace(b"\xc2\x85", b"\\u0085")
        .replace(b"\xe2\x80\xa8", b"\\u2028")
        .replace(b"\xe2\x80\xa9", b"\\u2029")
    )


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON field")
        obj[key] = value
    return obj


def reject_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def decode(data):
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=unique_keys,
        parse_constant=reject_constant,
    )


def error_event(name, value, trace=""):
    return {"type": "error", "name": name, "value": value, "traceback": trace}


def output_limit():
    return ExecutionError("OutputLimitExceeded", "Execution exceeded its output limit")


def worker_exit():
    return ExecutionError(
        "UnexpectedEndOfExecution", "Execution worker stopped unexpectedly"
    )


def stop_group(process):
    # Keep the leader unreaped until the last signal, so its PGID cannot be reused.
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        if sig != signal.SIGKILL:
            time.sleep(SIGNAL_GRACE)
    process.wait()
    # Linux reparents orphaned group members to this server (the subreaper).
    while True:
        try:
            os.waitpid(-process.pid, 0)
        except ChildProcessError:
            break


class Worker:
    def __init__(self, language, cwd):
        self.channel, child = socket.socketpair()
        try:
            with child:
                self.process = subprocess.Popen(
                    [
                        sys.executable,
                        "-u",
                        SCRIPT,
                        "--worker",
                        str(child.fileno()),
                        language,
                    ],
                    cwd=cwd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    pass_fds=(child.fileno(),),
                    start_new_session=True,
                )
        except OSError:
            self.channel.close()
            raise
        self.channel.setblocking(False)

    def close(self):
        try:
            stop_group(self.process)
        finally:
            self.channel.close()


class Context:
    def __init__(self, language, cwd, context_id=None):
        self.id = context_id or str(uuid.uuid4())
        self.language = language
        self.cwd = cwd
        self.lock = threading.Lock()
        self.retiring = threading.Event()
        self.worker = None
        self.count = 0

    def info(self):
        return {"id": self.id, "language": self.language, "cwd": self.cwd}

    def start(self):
        if self.worker is None:
            self.worker = Worker(self.language, self.cwd)
        return self.worker

    def reset(self):
        if self.worker is not None:
            self.worker.close()
            self.worker = None
        self.count = 0


class InterpreterServer(ThreadingHTTPServer):
    request_queue_size = MAX_CONNECTIONS
    daemon_threads = False

    def __init__(self, address):
        self.stopping = threading.Event()
        self.connections = set()
        self.connections_lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.registry_lock = threading.Lock()
        self.cwd = "/home/user" if os.path.isdir("/home/user") else os.getcwd()
        if "HOME" not in os.environ:
            try:
                home = pwd.getpwuid(os.getuid()).pw_dir
            except KeyError:
                home = self.cwd
            os.environ.setdefault("HOME", home or self.cwd)
        self.contexts = {}
        self.defaults = {}
        for language in LANGUAGES:
            self.defaults[language] = self.new_context(language, self.cwd).id
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.setblocking(False)
                request.send(
                    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        with self.connections_lock:
            self.connections.add(request)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.release_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.release_request(request)

    def release_request(self, request):
        with self.connections_lock:
            self.connections.remove(request)
        self.slots.release()

    def server_close(self):
        self.stopping.set()
        with self.connections_lock:
            for connection in self.connections:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        super().server_close()
        for context in self.contexts.values():
            context.reset()

    def new_context(self, language, cwd):
        # Caller holds registry_lock once the server is accepting requests.
        if len(self.contexts) >= MAX_CONTEXTS:
            raise RequestError(429, "Context limit reached")
        context = Context(language, cwd)
        self.contexts[context.id] = context
        return context

    def lookup(self, context_id, language):
        # Caller holds registry_lock.
        if context_id is None:
            context_id = self.defaults.get(language)
            if context_id is None:
                context = self.new_context(language, self.cwd)
                self.defaults[language] = context.id
                return context
        context = self.contexts.get(context_id)
        if context is None:
            raise RequestError(404, f"Context {context_id} not found")
        if context.retiring.is_set():
            raise RequestError(409, f"Context {context_id} is being reset")
        return context

    def retire(self, context_id, restart):
        with self.registry_lock:
            context = self.lookup(context_id, None)
            context.retiring.set()
        with context.lock:
            context.reset()
        with self.registry_lock:
            if restart:
                self.contexts[context_id] = Context(
                    context.language, context.cwd, context_id
                )
            else:
                del self.contexts[context_id]
                if self.defaults.get(context.language) == context_id:
                    del self.defaults[context.language]


def make_server(address):
    """Bind the HTTP server and enable Linux process-group orphan reaping.

    Call server_close() after stopping serve_forever() to reap all workers.
    """
    if sys.platform == "linux":
        # Adopt grandchildren orphaned during group cancellation; wait only in
        # each worker's group, never for another context or caller's processes.
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
    return InterpreterServer(address)


def string_field(obj, name, *, required=False):
    value = obj.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise RequestError(422, f"{name} must be a string")
    if SURROGATE.search(value):
        raise RequestError(422, f"{name} must be valid Unicode")
    return value


def language_field(value):
    language = (value or "python").strip().lower()
    if language not in LANGUAGES:
        raise RequestError(400, "Supported languages are python and bash")
    return language


def env_field(obj):
    env = obj.get("env_vars")
    if env is None:
        return {}
    if not isinstance(env, dict):
        raise RequestError(422, "env_vars must be an object")
    for key in env:
        if (
            not key
            or "=" in key
            or "\0" in key
            or "\0" in string_field(env, key, required=True)
        ):
            raise RequestError(422, "Invalid environment variable")
        if SURROGATE.search(key):
            raise RequestError(422, "Invalid environment variable name")
    return env


class RequestReader(io.RawIOBase):
    """Apply a total deadline across all socket reads of a header or body."""

    def __init__(self, connection):
        self.connection = connection
        self.deadline = time.monotonic() + IO_TIMEOUT

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.connection.settimeout(remaining)
        return self.connection.recv_into(buffer)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass  # Do not log code, context IDs, request paths, headers, or bodies.

    def setup(self):
        super().setup()
        self.rfile.close()
        self.input = RequestReader(self.connection)
        self.rfile = io.BufferedReader(self.input)

    def handle(self):
        try:
            super().handle()
        except OSError:
            pass  # The client disappeared while reading or writing HTTP.

    def handle_expect_100(self):
        try:
            self.content_length()
        except RequestError as exc:
            self.respond(exc.status, str(exc), "text/plain")
            return False
        self.connection.settimeout(IO_TIMEOUT)
        return super().handle_expect_100()

    def content_length(self):
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get_all("Transfer-Encoding") or len(lengths) > 1:
            raise RequestError(400, "Invalid request framing")
        if not lengths:
            return 0
        length = lengths[0].strip()
        if not re.fullmatch(r"[0-9]+", length):
            raise RequestError(400, "Invalid Content-Length")
        length = length.lstrip("0") or "0"
        if len(length) > len(str(MAX_BODY)) or int(length) > MAX_BODY:
            raise RequestError(413, "Request body is too large")
        return int(length)

    def body(self, *allowed, empty=False, invalid_status=422):
        length = self.content_length()
        if length == 0 and empty:
            return {}
        types = self.headers.get_all("Content-Type", [])
        if types and (
            len(types) != 1 or self.headers.get_content_type() != "application/json"
        ):
            raise RequestError(415, "Expected application/json")
        self.input.deadline = time.monotonic() + IO_TIMEOUT
        try:
            data = self.rfile.read(length)
            if len(data) != length:
                raise RequestError(400, "Incomplete request body")
        except TimeoutError as exc:
            raise RequestError(408, "Request body timed out") from exc
        try:
            obj = decode(data)
        except (ValueError, RecursionError) as exc:
            raise RequestError(invalid_status, "Invalid JSON") from exc
        if not isinstance(obj, dict) or obj.keys() - allowed:
            raise RequestError(invalid_status, "Unexpected request fields")
        return obj

    def headers_for(self, status, media_type, length=None):
        self.close_connection = True
        self.connection.settimeout(IO_TIMEOUT)
        self.send_response(status)
        self.send_header("Content-Type", media_type)
        self.send_header("Connection", "close")
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.end_headers()

    def respond(self, status, value, media_type="application/json"):
        payload = value.encode("utf-8") if media_type == "text/plain" else encode(value)
        self.headers_for(status, media_type, len(payload))
        self.wfile.write(payload)

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def route(self):
        try:
            self.content_length()
            try:
                path = urlsplit(self.path).path
            except ValueError as exc:
                raise RequestError(400, "Invalid request path") from exc
            if self.command == "GET" and path == "/health":
                self.respond(200, "OK")
            elif self.command == "GET" and path == "/contexts":
                with self.server.registry_lock:
                    contexts = [
                        c.info()
                        for c in self.server.contexts.values()
                        if not c.retiring.is_set()
                    ]
                self.respond(200, contexts)
            elif self.command == "POST" and path == "/contexts":
                self.create_context()
            elif self.command == "POST" and path == "/execute":
                self.execute()
            else:
                parts = path.split("/")
                restart = (
                    self.command == "POST" and len(parts) == 4 and parts[3] == "restart"
                )
                delete = self.command == "DELETE" and len(parts) == 3
                if not (restart or delete) or parts[1] != "contexts" or not parts[2]:
                    raise RequestError(404, "Not found")
                self.body(empty=True, invalid_status=400)
                self.server.retire(parts[2], restart)
                self.respond(200, None)
        except RequestError as exc:
            self.respond(exc.status, str(exc), "text/plain")

    def create_context(self):
        body = self.body("language", "cwd", empty=True)
        language = language_field(string_field(body, "language"))
        path = string_field(body, "cwd")
        if path and "\0" in path:
            raise RequestError(422, "Invalid working directory")
        cwd = os.path.abspath(
            os.path.join(self.server.cwd, os.path.expanduser(path or ""))
        )
        if not os.path.isdir(cwd) or not os.access(cwd, os.X_OK):
            raise RequestError(500, "Failed to set working directory")
        with self.server.registry_lock:
            context = self.server.new_context(language, cwd)
        self.respond(200, context.info())

    def send_frame(self, payload):
        # Bound blocked writes as well as reads, e.g. if a client stops consuming.
        self.wfile.write(payload + b"\n")

    def send_event(self, event):
        self.send_frame(encode_event(event))

    def execute(self):
        body = self.body("code", "context_id", "language", "env_vars")
        code = string_field(body, "code", required=True)
        context_id = string_field(body, "context_id")
        language = string_field(body, "language")
        if context_id is not None and language is not None:
            raise RequestError(
                400, "Only one of context_id or language can be provided"
            )
        env = env_field(body)
        language = language_field(language)
        with self.server.registry_lock:
            context = self.server.lookup(context_id, language)
        if context.language == "bash" and any(
            not BASH_NAME.fullmatch(key) for key in env
        ):
            raise RequestError(
                422, "Bash environment variable names must be shell identifiers"
            )

        self.headers_for(200, "application/json")
        run = Execution(self, context)
        acquired = False
        dispatched = False
        complete = False
        try:
            while not acquired:
                run.check()
                acquired = context.lock.acquire(timeout=POLL_INTERVAL)
                if not acquired:
                    run.keepalive()
            run.check()
            try:
                worker = context.start()
            except OSError as exc:
                raise ExecutionError(
                    "WorkerStartError", "Failed to start execution worker"
                ) from exc
            dispatched = True
            context.count += 1
            self.send_event(
                {"type": "number_of_executions", "execution_count": context.count}
            )
            command = {"code": code}
            if env:
                command["env_vars"] = env
            run.pump(worker, encode(command))
            complete = True
        except (ClientGone, OSError):
            return
        except ExecutionError as exc:
            self.connection.settimeout(IO_TIMEOUT)
            self.send_event(error_event(exc.name, str(exc)))
        finally:
            if acquired:
                try:
                    if dispatched and not complete:
                        context.reset()
                finally:
                    context.lock.release()
        self.connection.settimeout(IO_TIMEOUT)
        self.send_event({"type": "end_of_execution"})


class Execution:
    def __init__(self, handler, context):
        self.handler = handler
        self.context = context
        now = time.monotonic()
        self.deadline = now + EXECUTION_TIMEOUT
        self.next_keepalive = now + KEEPALIVE_INTERVAL
        self.frames = 0
        self.client = select.poll()
        self.client.register(handler.connection, select.POLLIN)
        self.sizes = {"stdout": 0, "stderr": 0, "result": 0, "error": 0}
        self.raw_sizes = dict.fromkeys(LOG_STREAMS, 0)
        self.decoders = {
            name: codecs.getincrementaldecoder("utf-8")("replace")
            for name in LOG_STREAMS
        }

    def check(self):
        if self.handler.server.stopping.is_set():
            raise ClientGone
        # One request per connection. Readability (including EOF), a hangup
        # or a socket error after the request body ends the stream.
        if self.client.poll(0):
            raise ClientGone
        if self.context.retiring.is_set():
            raise ExecutionError(
                "ExecutionCancelled", "Context was restarted or deleted"
            )
        self.remaining()

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ExecutionError("TimeoutError", "Execution time limit exceeded")
        return remaining

    def keepalive(self):
        if time.monotonic() >= self.next_keepalive:
            self.frame(b'{"type":"keepalive"}')

    def frame(self, payload):
        self.frames += 1
        if self.frames > MAX_FRAMES:
            raise output_limit()
        self.handler.connection.settimeout(min(IO_TIMEOUT, self.remaining()))
        self.handler.send_frame(payload)
        self.next_keepalive = time.monotonic() + KEEPALIVE_INTERVAL

    def charge(self, stream, size):
        self.sizes[stream] += size
        if self.sizes[stream] > MAX_OUTPUT:
            raise output_limit()

    def emit_log(self, stream, data, *, final=False):
        self.raw_sizes[stream] += len(data)
        if self.raw_sizes[stream] > MAX_OUTPUT:
            raise output_limit()
        text = self.decoders[stream].decode(data, final=final)
        if text:
            rendered = len(text) if text.isascii() else len(text.encode("utf-8"))
            self.charge(stream, rendered)
            self.frame(
                encode_event({"type": stream, "text": text, "timestamp": time.time_ns()})
            )

    def log(self, stream, pipe, size=CHUNK):
        try:
            data = os.read(pipe, size)
        except BlockingIOError:
            return None
        self.emit_log(stream, data)
        return len(data)

    def finish_logs(self, logs):
        # Deliver everything already written without waiting for descendants
        # to exit, or chasing writes that arrive after cell completion.
        pending = {
            stream: struct.unpack("i", fcntl.ioctl(pipe, termios.FIONREAD, b"\0" * 4))[0]
            for stream, pipe in logs.items()
        }
        for stream, size in pending.items():
            while size:
                self.check()
                read = self.log(stream, logs[stream], min(CHUNK, size))
                if not read:
                    break
                size -= read
            self.emit_log(stream, b"", final=True)

    def pump(self, worker, command):
        # A nonblocking selector keeps client disconnects and deadlines visible
        # during both command delivery and silent execution in the worker.
        pending = iter((memoryview(LENGTH.pack(len(command))), memoryview(command)))
        outgoing = next(pending)
        channel = worker.channel
        reader = FrameReader(channel)
        with (
            ExitStack() as reads,
            ExitStack() as writes,
            selectors.DefaultSelector() as ready,
        ):
            # Each command gets new pipes. Closing their read ends at completion
            # discards late writes; inherited descriptors can never target a new cell.
            logs = {}
            fds = []
            for stream in LOG_STREAMS:
                read, write = os.pipe()
                reads.callback(os.close, read)
                writes.callback(os.close, write)
                os.set_blocking(read, False)
                ready.register(read, selectors.EVENT_READ, stream)
                logs[stream] = read
                fds.append(write)
            ready.register(self.handler.connection, selectors.EVENT_READ, "client")
            ready.register(
                channel, selectors.EVENT_READ | selectors.EVENT_WRITE, "worker"
            )
            while True:
                self.check()
                self.keepalive()
                wait = min(self.deadline, self.next_keepalive) - time.monotonic()
                events = ready.select(max(0, min(wait, POLL_INTERVAL)))
                # Drain pipes first when log output and a result become ready together.
                for key, _ in events:
                    if key.data in logs and self.log(key.data, key.fileobj) == 0:
                        ready.unregister(key.fileobj)
                for key, actions in events:
                    if key.data == "client":
                        self.check()
                    elif key.data == "worker":
                        if actions & selectors.EVENT_WRITE:
                            try:
                                if fds:
                                    sent = socket.send_fds(channel, [outgoing], fds)
                                    if sent:
                                        writes.close()
                                        fds.clear()
                                else:
                                    sent = channel.send(outgoing)
                                outgoing = outgoing[sent:]
                            except BlockingIOError:
                                pass
                            except OSError as exc:
                                raise worker_exit() from exc
                            if not outgoing:
                                outgoing = next(pending, None)
                                if outgoing is None:
                                    ready.modify(
                                        channel, selectors.EVENT_READ, "worker"
                                    )
                        if actions & selectors.EVENT_READ:
                            payload = reader.read()
                            if payload is not None:
                                event = child_event(payload)
                                if event == "done":
                                    self.finish_logs(logs)
                                    return
                                self.charge(event, len(payload))
                                self.frame(payload)


class FrameReader:
    def __init__(self, channel):
        self.channel = channel
        self.size = LENGTH.size
        self.buf = bytearray()
        self.header = True

    def read(self):
        try:
            chunk = self.channel.recv(min(CHUNK, self.size - len(self.buf)))
        except BlockingIOError:
            return None
        except OSError as exc:
            raise worker_exit() from exc
        if not chunk:
            raise worker_exit()
        self.buf.extend(chunk)
        if len(self.buf) < self.size:
            return None
        if self.header:
            (self.size,) = LENGTH.unpack(self.buf)
            if not 0 < self.size <= MAX_OUTPUT:
                raise output_limit()
            self.buf.clear()
            self.header = False
            return None
        payload = self.buf
        self.buf = bytearray()
        self.size = LENGTH.size
        self.header = True
        return payload


def child_event(payload):
    # Only data crosses the process boundary, including when a worker is hostile.
    if any(sep in payload for sep in (b"\n", b"\r", b"\xc2\x85", b"\xe2\x80\xa8", b"\xe2\x80\xa9")):
        raise worker_exit()
    try:
        obj = decode(payload)
        kind = obj["type"]
        if kind == "done" and len(obj) == 1:
            return kind
        if kind == "error" and obj.keys() == {"type", "name", "value", "traceback"}:
            if all(isinstance(obj[k], str) for k in ("name", "value", "traceback")):
                return kind
        if kind == "result" and type(obj["is_main_result"]) is bool:
            for key, value in obj.items():
                if key in ("type", "is_main_result"):
                    continue
                expected = dict if key in OBJECT_FIELDS else str
                if (
                    key not in OBJECT_FIELDS and key not in MIME_FIELDS.values()
                ) or not isinstance(value, expected):
                    break
            else:
                return kind
    except (KeyError, TypeError, ValueError, RecursionError):
        pass
    raise worker_exit()


class ChildOutput:
    def __init__(self, channel):
        self.channel = channel

    def send(self, event):
        payload = encode_event(event)
        if len(payload) > MAX_OUTPUT:
            raise output_limit()
        self.channel.sendall(LENGTH.pack(len(payload)))
        self.channel.sendall(payload)

    def result(self, value, main):
        if value is None and main:
            return
        data = {"text/plain": value if isinstance(value, str) else repr(value)}
        bundle = getattr(value, "_repr_mimebundle_", None)
        if callable(bundle):
            rich = bundle()
            if isinstance(rich, tuple):
                rich = rich[0]
            if rich is not None:
                data.update(rich)
        for mime, field in MIME_FIELDS.items():
            if mime in data:
                continue
            formatter = getattr(value, f"_repr_{field}_", None)
            if callable(formatter):
                rich = formatter()
                if (
                    isinstance(rich, tuple)
                    and len(rich) == 2
                    and isinstance(rich[1], dict)
                ):
                    rich = rich[0]
                if rich is not None:
                    data[mime] = rich
        event = {"type": "result", "is_main_result": main}
        for mime, content in data.items():
            if content is None:
                continue
            field = MIME_FIELDS.get(mime)
            if field in BINARY_FIELDS and isinstance(
                content, (bytes, bytearray, memoryview)
            ):
                if len(content) > MAX_OUTPUT * 3 // 4:
                    raise output_limit()
                content = base64.b64encode(content).decode("ascii")
            if field in OBJECT_FIELDS and not isinstance(content, dict):
                event.setdefault("extra", {})[mime] = content
            elif field is None:
                event.setdefault("extra", {})[mime] = content
            elif field in OBJECT_FIELDS or isinstance(content, str):
                event[field] = content
        self.send(event)

    def display(self, *values):
        for value in values:
            self.result(value, False)

    def figures(self):
        pyplot = sys.modules.get("matplotlib.pyplot")
        if pyplot is None:
            return
        try:
            figures = [pyplot.figure(number) for number in pyplot.get_fignums()]
            for fig in figures:
                data = io.BytesIO()
                fig.savefig(data, format="png")
                view = data.getbuffer()
                if len(view) > MAX_OUTPUT * 3 // 4:
                    raise output_limit()
                self.send(
                    {
                        "type": "result",
                        "is_main_result": False,
                        "text": repr(fig),
                        "png": base64.b64encode(view).decode("ascii"),
                    }
                )
        finally:
            pyplot.close("all")

    def exception(self, exc):
        if isinstance(exc, ExecutionError):
            self.send(error_event(exc.name, str(exc)))
            return
        self.send(
            error_event(
                type(exc).__name__,
                str(exc)[:CHUNK],
                "".join(traceback.format_exception(exc))[:CHUNK],
            )
        )


class PythonKernel:
    def __init__(self, output):
        os.environ.setdefault("MPLBACKEND", "Agg")
        self.output = output
        self.namespace = {"__name__": "__main__", "display": output.display}
        self.result_name = "_cellglen_result_" + uuid.uuid4().hex
        self.flags = 0
        import __future__

        self.future_flags = 0
        for name in __future__.all_feature_names:
            self.future_flags |= getattr(__future__, name).compiler_flag

    def run(self, code, env):
        previous = {key: os.environ.get(key) for key in env}
        try:
            os.environ.update(env)
            tree = ast.parse(code, "<cell>", "exec")
            has_result = bool(tree.body) and isinstance(tree.body[-1], ast.Expr)
            if has_result:
                last = tree.body[-1]
                target = ast.copy_location(
                    ast.Name(id=self.result_name, ctx=ast.Store()), last
                )
                tree.body[-1] = ast.copy_location(
                    ast.Assign(targets=[target], value=last.value), last
                )
            compiled = compile(tree, "<cell>", "exec", self.flags, dont_inherit=True)
            self.flags |= compiled.co_flags & self.future_flags
            exec(compiled, self.namespace)
            if has_result:
                result = self.namespace.pop(self.result_name)
                if result is not None:
                    self.namespace["_"] = result
                    self.output.result(result, True)
        finally:
            try:
                self.output.figures()
            finally:
                for key, value in previous.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value


class BashKernel:
    def __init__(self, output):
        self.output = output
        # Keep control input separate from the shell program's stdin and keep
        # completion notifications out of the user's stdout/stderr streams.
        script_read, self.script_write = os.pipe()
        self.status_read, status_write = os.pipe()
        try:
            env = {key: value for key, value in os.environ.items() if key != "BASH_ENV"}
            self.shell = subprocess.Popen(
                ["/bin/bash", "--noprofile", "--norc", f"/proc/self/fd/{script_read}"],
                stdin=subprocess.DEVNULL,
                pass_fds=(script_read, status_write),
                env=env,
            )
        finally:
            os.close(script_read)
            os.close(status_write)
        self.script = os.fdopen(self.script_write, "wb")
        self.status = os.fdopen(self.status_read, "rb")
        self.status_fd = status_write

    def run(self, code, env, stdout, stderr):
        tag = "_cg_" + uuid.uuid4().hex
        saved, key, declaration, status = (
            tag + suffix for suffix in ("_saved", "_key", "_decl", "_status")
        )
        lines = ["{"]
        if env:
            names = " ".join(env)
            values = " ".join(
                shlex.quote(f"{key}={value}") for key, value in env.items()
            )
            lines.extend(
                (
                    f"{saved}=()",
                    f"for {key} in {names}; do",
                    f'  if {declaration}=$(builtin declare -p "${key}" 2>/dev/null); then',
                    f'    {saved}+=("${declaration}")',
                    "  fi",
                    "done",
                    f"if builtin export {values}; then",
                    f"  builtin eval -- {shlex.quote(code)}",
                    f"  {status}=$?",
                    "else",
                    f"  {status}=$?",
                    "fi",
                    f"builtin unset -v -- {names} || builtin exit 1",
                    f'for {declaration} in "${{{saved}[@]}}"; do',
                    f'  builtin eval -- "builtin ${declaration}" || builtin exit 1',
                    "done",
                    f"builtin unset -v -- {saved} {key} {declaration}",
                )
            )
        else:
            lines.extend((f"builtin eval -- {shlex.quote(code)}", f"{status}=$?"))
        # The shell stays alive; only this block and the jobs it starts get
        # this command's descriptors. The worker keeps them open until status.
        fd_root = f"/proc/{os.getpid()}/fd"
        lines.extend(
            (
                f"}} >|{fd_root}/{stdout} 2>|{fd_root}/{stderr}",
                f'builtin printf "%s\\n" "${status}" >&{self.status_fd}',
                f"builtin unset -v -- {status}",
            )
        )
        try:
            self.script.write(("\n".join(lines) + "\n").encode("utf-8"))
            self.script.flush()
            with selectors.DefaultSelector() as ready:
                ready.register(self.status, selectors.EVENT_READ)
                while not ready.select(POLL_INTERVAL):
                    if self.shell.poll() is not None:
                        raise BrokenPipeError
                exit_status = self.status.readline(16)
            if not exit_status.endswith(b"\n") or not exit_status.strip().isdigit():
                raise BrokenPipeError
        except BrokenPipeError:
            # The shell state cannot be restored if it was explicitly exited.
            # Closing IPC lets the server report the failure and retire this group.
            os._exit(1)
        if int(exit_status):
            self.output.send(
                error_event(
                    "BashError", f"Command exited with status {int(exit_status)}"
                )
            )


def worker_main(fd, language):
    with socket.socket(fileno=fd) as channel, channel.makefile("rb") as requests:
        os.set_inheritable(fd, False)
        output = ChildOutput(channel)
        kernel = PythonKernel(output) if language == "python" else BashKernel(output)
        while True:
            # The first bytes of the header carry the command's two pipe
            # writers. Receive them atomically close-on-exec, even if user
            # threads from previous Python cells are still spawning processes.
            header, rights, _, _ = channel.recvmsg(
                LENGTH.size, socket.CMSG_SPACE(LOG_FDS.size), socket.MSG_CMSG_CLOEXEC
            )
            if not header:
                return
            ((_, _, descriptors),) = rights
            pipes = LOG_FDS.unpack(descriptors)
            with ExitStack() as run:
                for pipe in pipes:
                    run.callback(os.close, pipe)
                if len(header) < LENGTH.size:
                    header += requests.read(LENGTH.size - len(header))
                if len(header) != LENGTH.size:
                    return
                (size,) = LENGTH.unpack(header)
                if not 0 < size <= MAX_BODY:
                    return
                payload = requests.read(size)
                if len(payload) != size:
                    return
                request = decode(payload)
                args = ()
                if language == "python":
                    for target, pipe in enumerate(pipes, 1):
                        previous = os.dup(target)
                        run.callback(os.close, previous)
                        run.callback(os.dup2, previous, target)
                        os.dup2(pipe, target)
                else:
                    args = pipes
                try:
                    kernel.run(request["code"], request.get("env_vars", {}), *args)
                except BaseException as exc:
                    output.exception(exc)
            output.send({"type": "done"})


def main():
    stopping = False

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    with make_server(("0.0.0.0", PORT)) as server:
        server.timeout = POLL_INTERVAL
        while not stopping:
            server.handle_request()


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        worker_main(int(sys.argv[2]), sys.argv[3])
    else:
        main()
