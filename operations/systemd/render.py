#!/usr/bin/env python3
"""Render local systemd units; never inspect configuration or run a service.

The existing output parent must be owned by the invoking identity or root and
not writable by other identities. Its ancestors and same-identity writers must
be trusted by the caller. Output is new-only, not an atomic installation: any
failure leaves the new directory and whatever files reached it in place.
"""

import json
import os
import stat
import sys


USAGE = """usage: python3 operations/systemd/render.py --uid POSITIVE --bin-dir ABS --config-dir ABS --output-dir NEW_ABS --stop-timeout-seconds N --restart-delay-seconds N --start-limit N [--role all|builder]

The first seven options are required. Use --help alone for this inspection-only help.
Role: all (default: controller, node, gateway) or builder (standalone template builder).
UID: 1..4294967294 excluding systemd's reserved 65535;
stop timeout: 31..2147483647 seconds; restart delay: 1..2147483647 seconds;
start limit: 0..2147483647 (0 restarts indefinitely; positive limits count
starts within five minutes and restart only on failure).
Decimal inputs are canonicalized.
Paths must be absolute, without control characters or '.'/'..' segments.
systemd v252 forbids either quote character and backslash in executable paths:
these are refused in --bin-dir, but supported in --config-dir arguments.
Every complete executable path must fit 4095 filesystem bytes, with no path
component exceeding 255 filesystem bytes. These limits include each binary name.
Spaces, literal dollar signs and percent signs are supported in both paths.
The output parent must already exist, be trusted, and not be group/world writable.
Creates only a new private output directory and the selected private unit files.
Does not inspect binaries/configuration, install units, or contact a manager.
Failure preserves partial output; never reuse or automatically remove it.
"""

REQUIRED_OPTIONS = (
    "--uid",
    "--bin-dir",
    "--config-dir",
    "--output-dir",
    "--stop-timeout-seconds",
    "--restart-delay-seconds",
    "--start-limit",
)
OPTIONS = (*REQUIRED_OPTIONS, "--role")

BINARY = "cellglen"

# The foreground subcommands (`cellglen serve {controller,node-agent,gateway}`)
# accept -config and handle SIGTERM and SIGHUP. No operator action flags belong here.
ROLES = (
    ("controller", ("serve", "controller"), "controller.json", "process"),
    ("node", ("serve", "node-agent"), "node.json", "process"),
    ("gateway", ("serve", "gateway"), "gateway.json", "mixed"),
)

# The node agent and builder can run the root-owned vmm-helper through `sudo -n`,
# so their units cannot set NoNewPrivileges. The service process still has no
# effective, permitted or ambient capabilities; the bounding set only caps what
# sudo and the helper can reach. Each entry is required by an observed helper step:
# SETUID/SETGID (sudo, VMM UID drop), SYS_ADMIN (namespaces, mounts,
# pivot_root, clone3 cgroup placement), NET_ADMIN (netns, veth, TAP, nft),
# SYS_RESOURCE (sudo resource limits, VMM rlimits), DAC_OVERRIDE and CHOWN/
# FOWNER (jail setup and handing outputs between node and VMM UIDs), KILL
# (stopping a VMM owned by its jail UID), AUDIT_WRITE (sudo's audit record of
# each helper invocation; without it sudo still runs but the record is lost).
NODE_HELPER_CAPABILITIES = (
    "CAP_SETUID", "CAP_SETGID", "CAP_SYS_ADMIN", "CAP_NET_ADMIN",
    "CAP_SYS_RESOURCE", "CAP_DAC_OVERRIDE", "CAP_CHOWN", "CAP_FOWNER",
    "CAP_KILL", "CAP_AUDIT_WRITE",
)


def privilege_policy(role):
    if role in ("node", "builder"):
        return ("NoNewPrivileges=no\n"
                "CapabilityBoundingSet=" + " ".join(NODE_HELPER_CAPABILITIES) + "\n"
                "AmbientCapabilities=\n")
    return ("NoNewPrivileges=yes\n"
            "CapabilityBoundingSet=\n"
            "AmbientCapabilities=\n")


class Rejection(Exception):
    """A fixed public code, never an exception containing operator input."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def decimal(value, minimum, maximum, code):
    if not value or any(char < "0" or char > "9" for char in value):
        raise Rejection(code)
    # Bound the significant digits before int(): even enormous input must get a
    # sanitized refusal, not Python's integer-string conversion-limit exception.
    significant = value.lstrip("0") or "0"
    if len(significant) > len(str(maximum)):
        raise Rejection(code)
    number = int(significant)
    if not minimum <= number <= maximum:
        raise Rejection(code)
    return str(number)


def absolute_path(value):
    if (not value.startswith("/")
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)
            or any(segment in (".", "..") for segment in value.split("/"))):
        raise Rejection("invalid_path")
    try:
        os.fsencode(value)
    except UnicodeError:
        raise Rejection("invalid_path") from None
    # Repeated separators are valid; remove trailing separators only, so a new
    # output's basename cannot inadvertently name an existing symlink target.
    return value.rstrip("/") or "/"


def parse_arguments(arguments):
    values = {}
    index = 0
    while index < len(arguments):
        token = arguments[index]
        flag, separator, value = token.partition("=")
        if flag not in OPTIONS or flag in values:
            raise Rejection("invalid_arguments")
        if not separator:
            index += 1
            if index == len(arguments) or arguments[index].startswith("--"):
                raise Rejection("invalid_arguments")
            value = arguments[index]
        values[flag] = value
        index += 1
    if any(flag not in values for flag in REQUIRED_OPTIONS):
        raise Rejection("missing_arguments")
    if values.setdefault("--role", "all") not in ("all", "builder"):
        raise Rejection("invalid_role")

    values["--uid"] = decimal(values["--uid"], 1, 4294967294, "invalid_uid")
    if values["--uid"] == "65535":
        raise Rejection("invalid_uid")
    for flag, minimum in (("--stop-timeout-seconds", 31),
                          ("--restart-delay-seconds", 1), ("--start-limit", 0)):
        values[flag] = decimal(values[flag], minimum, 2147483647, "invalid_policy")
    for flag in ("--bin-dir", "--config-dir", "--output-dir"):
        values[flag] = absolute_path(values[flag])
    # v252 config_parse_exec() applies string_is_safe() to the decoded program
    # path, prohibiting quotes/backslash even when their unit syntax is escaped.
    # Configuration arguments have no such restriction; do not narrow them.
    if any(char in values["--bin-dir"] for char in ("'", '"', "\\")):
        raise Rejection("invalid_executable_path")
    # Check the complete decoded path, not its escaped unit representation
    # or Unicode character counts: v252 path_is_valid() enforces these bounds.
    executable = os.fsencode(values["--bin-dir"].rstrip("/") + "/" + BINARY)
    if (len(executable) > 4095
            or any(len(component) > 255 for component in executable.split(b"/"))):
        raise Rejection("invalid_executable_path")
    if values["--output-dir"] == "/":
        raise Rejection("output_exists")
    return values


def quote_argument(value):
    """Quote systemd syntax, not shell syntax; callers disable $ expansion.

    Percent specifiers are still expanded with the ':' executable prefix, so
    double them. Byte escapes preserve non-ASCII filenames without depending on
    the locale used to read a unit. No operator bytes can introduce a new line.
    """
    escaped = []
    for byte in os.fsencode(value):
        if byte == ord("%"):
            escaped.append("%%")
        elif byte in (ord('"'), ord("\\")):
            escaped.append("\\" + chr(byte))
        elif byte < 32 or byte >= 127:
            escaped.append("\\x{:02x}".format(byte))
        else:
            escaped.append(chr(byte))
    return '"' + "".join(escaped) + '"'


def render_units(values):
    units = {}
    if values["--role"] == "builder":
        roles = (("builder", ("builder", "serve"), "builder.json", "process"),)
        dependencies = ("Wants=network-online.target cellglen-vmm-helper.service\n"
                        "After=network-online.target cellglen-vmm-helper.service\n")
        # The standalone builder does not handle SIGHUP.
        reload_command = ""
    else:
        roles = ROLES
        dependencies = "Wants=network-online.target\nAfter=network-online.target\n"
        reload_command = "ExecReload=/bin/kill -HUP $MAINPID\n"
    executable = values["--bin-dir"].rstrip("/") + "/" + BINARY
    start_limit = values["--start-limit"]
    if start_limit == "0":
        start_limits = "StartLimitIntervalSec=0\n"
        restart = "always"
    else:
        start_limits = "StartLimitIntervalSec=300s\nStartLimitBurst=" + start_limit + "\n"
        restart = "on-failure"
    for role, subcommands, config, kill_mode in roles:
        configuration = values["--config-dir"].rstrip("/") + "/" + config
        # ':' is systemd's native no-environment-expansion prefix, not a shell
        # wrapper. In particular, dollar signs in executable paths stay literal.
        command = ":" + " ".join(quote_argument(arg) for arg in
                                  (executable, *subcommands, "-config", configuration))
        units["cellglen-" + role + ".service"] = (
            "[Unit]\n"
            "Description=Cellglen " + role + "\n"
            + dependencies + start_limits +
            "CollectMode=inactive\n"
            "\n"
            "[Service]\n"
            "Type=exec\n"
            "User=" + values["--uid"] + "\n"
            "UMask=0077\n"
            "LimitCORE=0\n"
            "LimitNOFILE=1048576\n"
            "TasksMax=infinity\n"
            + privilege_policy(role) +
            "ExecStart=" + command + "\n"
            + reload_command +
            "Restart=" + restart + "\n"
            "RestartSec=" + values["--restart-delay-seconds"] + "s\n"
            "TimeoutStopSec=" + values["--stop-timeout-seconds"] + "s\n"
            "KillSignal=SIGTERM\n"
            "SendSIGKILL=yes\n"
            "KillMode=" + kill_mode + "\n"
            "OOMPolicy=continue\n"
            "OOMScoreAdjust=-900\n"
            "StandardOutput=journal\n"
            "StandardError=journal\n"
            "SyslogIdentifier=cellglen-" + role + "\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        ).encode("ascii")
    return units


def same_directory(parent_fd, basename, directory_fd):
    linked = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
    opened = os.fstat(directory_fd)
    return (stat.S_ISDIR(linked.st_mode)
            and (linked.st_dev, linked.st_ino) == (opened.st_dev, opened.st_ino)
            and opened.st_uid == os.geteuid()
            and stat.S_IMODE(opened.st_mode) == 0o700)


def publish_units(output, units):
    parent, basename = os.path.split(output)
    # A trailing separator would make open() follow a final symlink despite
    # O_NOFOLLOW. Repeated separators elsewhere retain their normal meaning.
    parent = parent.rstrip("/") or "/"
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent_fd = os.open(parent, directory_flags)
    directory_fd = None
    old_umask = None
    try:
        parent_info = os.fstat(parent_fd)
        if (parent_info.st_uid not in (0, os.geteuid())
                or stat.S_IMODE(parent_info.st_mode) & 0o022):
            raise Rejection("untrusted_output_parent")
        # This CLI is single-threaded. Restore the caller's process umask even
        # on failure; exact modes must not depend on a more restrictive umask.
        old_umask = os.umask(0o077)
        try:
            os.mkdir(basename, mode=0o700, dir_fd=parent_fd)
        except FileExistsError:
            raise Rejection("output_exists") from None
        directory_fd = os.open(basename, directory_flags, dir_fd=parent_fd)
        # Clear inherited setgid/default-ACL mode effects on our new inode.
        os.fchmod(directory_fd, 0o700)
        if not same_directory(parent_fd, basename, directory_fd):
            raise Rejection("publication_uncertain")
        os.fsync(parent_fd)
        for filename, content in units.items():
            file_fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                              | os.O_NOFOLLOW | os.O_CLOEXEC,
                              0o600, dir_fd=directory_fd)
            try:
                os.fchmod(file_fd, 0o600)
                with os.fdopen(file_fd, "wb", closefd=False) as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(file_fd)
            finally:
                os.close(file_fd)
            os.fsync(directory_fd)
        if not same_directory(parent_fd, basename, directory_fd):
            raise Rejection("publication_uncertain")
        os.fsync(directory_fd)
        os.fsync(parent_fd)
    finally:
        if old_umask is not None:
            os.umask(old_umask)
        try:
            if directory_fd is not None:
                os.close(directory_fd)
        finally:
            os.close(parent_fd)


def emit_output(text):
    # Bypass TextIOWrapper buffering: a failed completion must not be retried
    # during interpreter shutdown or turn into an unsanitized flush traceback.
    remaining = text.encode("ascii")
    try:
        while remaining:
            written = os.write(1, remaining)
            if written <= 0:
                raise OSError()
            remaining = remaining[written:]
    except OSError:
        try:
            os.write(2, b'{"version":1,"ok":false,"error":"completion_output_io"}\n')
        except OSError:
            pass
        return False
    return True


def main(arguments=None):
    arguments = sys.argv[1:] if arguments is None else arguments
    if arguments == ["--help"]:
        return 0 if emit_output(USAGE) else 1
    try:
        values = parse_arguments(arguments)
        units = render_units(values)
        publish_units(values["--output-dir"], units)
    except Rejection as failure:
        # Uncertain publication is an I/O failure, not an input refusal. Never
        # remove partial output or retry an effect after either kind of failure.
        status = 1 if failure.code == "publication_uncertain" else 2
        result = {"version": 1, "ok": False, "error": failure.code}
    except (OSError, ValueError):
        status = 1
        result = {"version": 1, "ok": False, "error": "output_io"}
    else:
        status = 0
        result = {"version": 1, "ok": True, "units": len(units)}
    return status if emit_output(json.dumps(result, separators=(",", ":")) + "\n") else 1


if __name__ == "__main__":
    sys.exit(main())
