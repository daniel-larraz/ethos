#!/usr/bin/env python3
"""Differential testing for Ethos.

Runs a reference Ethos binary and a candidate binary on the same inputs and
reports every case where their observable behaviour differs. It is meant to
be the definition of "done" for a reimplementation: the candidate matches when
`difftest.py run` reports no differences.

Subcommands:
  build-ref    build a Release reference binary from a git revision
  gen-proofs   generate a corpus of cvc5 CPC proofs from cvc5's regressions
  run          compare a reference and a candidate binary on the inputs
  fuzz         compare them on mutated inputs (fuzz.py)
  fuzz-replay  rerun saved fuzzing findings

See README.md in this directory for what counts as "the same".
Only the Python standard library is used.
"""

import argparse
import concurrent.futures
import dataclasses
import difflib
import gzip
import hashlib
import json
import os
import re
try:
    import resource  # POSIX only
except ImportError:
    resource = None
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_WORK = HERE / "work"

# ---------------------------------------------------------------------------
# Running one binary on one case
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Run:
    exit_code: int        # >= 0 exit status; < 0 killed by that signal
    timed_out: bool
    stdout: str
    stderr: str
    wall_s: float
    max_rss_kb: int
    out_of_memory: bool = False  # hit run_binary's memory_mb (and aborted)


# How Ethos (a C++ std::bad_alloc, or GMP's own message when GMP cannot
# allocate) and a Rust binary (the default allocation error handler) stop when
# an allocation fails.
OUT_OF_MEMORY_RE = re.compile(r"std::bad_alloc|^GNU MP: Cannot allocate memory"
                              r"|^memory allocation of \d+ bytes failed",
                              re.MULTILINE)


WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""


def platform_name():
    """The platform as Ethos's CI names it: linux, macOS or windows, then
    x86_64 or arm64."""
    import platform
    system = {"win32": "windows", "darwin": "macOS"}.get(sys.platform, "linux")
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64",
            "aarch64": "arm64"}.get(machine, machine)
    return f"{system}-{arch}"


PLATFORM = platform_name()

# Differences of `run` cases kept on purpose, on some platforms only:
# accepted-run.json maps a case name to {"platforms": [...], "reason": ...,
# "reference_starts_with": [...], "candidate": {outcome, stdout, stderr}}.
# A case passes there when the reference's stderr starts with one of the
# given texts and the candidate's normalized output is exactly the recorded
# one; any other change (in either binary) is a difference again.
ACCEPTED_RUN_FILE = HERE / "accepted-run.json"


def load_accepted_run():
    try:
        entries = json.loads(ACCEPTED_RUN_FILE.read_text())
    except FileNotFoundError:
        return {}
    return {name: e for name, e in entries.items() if PLATFORM in e["platforms"]}


def is_accepted(entry, ref_n, cand_n):
    first = "\n".join(ref_n["stderr"])
    return (any(first.startswith(t) for t in entry["reference_starts_with"])
            and cand_n == entry["candidate"])


def disable_core_dumps():
    """Ethos aborts on every error. Never let that write core files into
    the working directories (the repository, the corpus): children inherit
    this limit. Windows writes no core files."""
    if resource is not None:
        _, hard = resource.getrlimit(resource.RLIMIT_CORE)
        resource.setrlimit(resource.RLIMIT_CORE, (0, hard))


def cmake_env():
    """The environment for building the reference with CMake. Under MSYS2,
    as in Ethos's configure.sh, the generator is "MSYS Makefiles"."""
    env = dict(os.environ)
    if WINDOWS and "CMAKE_GENERATOR" not in env:
        env["CMAKE_GENERATOR"] = "MSYS Makefiles"
    return env


def find_gnu_time():
    """Returns the path of GNU time, or None.

    Peak memory has to be measured through it. A process started from Python
    is a copy of the Python process, and Linux keeps a process's peak RSS
    across exec, so wait4 on it reports at least Python's own size (about
    30 MiB). GNU time is small, and it reads the peak of the process it
    starts.
    """
    path = None if WINDOWS else shutil.which("time")
    if not path:
        return None
    try:
        out = subprocess.run([path, "--version"], capture_output=True,
                             text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return path if "GNU" in out.stdout + out.stderr else None


GNU_TIME = find_gnu_time()
PRLIMIT = sys.platform.startswith("linux") and shutil.which("prlimit")

# Part of the reference cache key: change it whenever the way time or memory
# is measured, or output is decoded, changes, so that cached results are not
# mixed with new ones.
MEASUREMENT = (("gnu-time-1" if GNU_TIME else "none-1" if WINDOWS else "wait4-1")
               + "/bytes-1/blocking-wait-1")


def run_binary(binary, args, cwd, timeout, stdin=None, memory_mb=None):
    """Runs `binary args` in `cwd`; returns its output, time and peak RSS.

    Output goes to temporary files rather than pipes so that a process
    producing a lot of output cannot block. The peak RSS comes from GNU time
    when it is installed (see find_gnu_time), and otherwise from wait4, which
    overstates it by the size of the Python process. `stdin` is a file to
    read standard input from; by default it is empty. `memory_mb` limits
    the address space (with prlimit, so on Linux only; elsewhere it is
    ignored); a run that fails an allocation under it is marked
    out_of_memory.

    On Windows there is no wait4, so the peak RSS is 0, and a timeout kills
    the process itself rather than a process group.
    """
    with open(stdin or os.devnull, "rb") as stdin_file, \
            tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, \
            tempfile.NamedTemporaryFile("r") as rss_file:
        command = [str(binary), *args]
        if memory_mb and PRLIMIT:
            command = ["prlimit", f"--as={memory_mb << 20}", "--", *command]
        if GNU_TIME:
            command = [GNU_TIME, "-q", "-f", "%M", "-o", rss_file.name, *command]
        start = time.monotonic()
        proc = subprocess.Popen(
            command,
            cwd=cwd,
            stdin=stdin_file,
            stdout=out,
            stderr=err,
            **({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS
               else {"start_new_session": True}),
        )
        # Block in wait4 so that the wall time is exact; a timer kills the
        # process group on timeout. (Polling with growing sleeps rounded
        # times up to the next poll: 33 ms read as 64 ms.)
        lock = threading.Lock()
        state = {"reaped": False, "timed_out": False}

        def kill():
            with lock:
                if state["reaped"]:
                    return
                state["timed_out"] = True
                try:
                    if WINDOWS:
                        proc.kill()
                    else:
                        os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    pass

        timer = threading.Timer(timeout, kill)
        timer.daemon = True
        timer.start()
        try:
            if WINDOWS:
                proc.wait()
                status, rusage = None, None
            else:
                pid, status, rusage = os.wait4(proc.pid, 0)
        finally:
            wall = time.monotonic() - start
            with lock:
                state["reaped"] = True
            timer.cancel()
        timed_out = state["timed_out"]
        if WINDOWS:
            maxrss = 0   # proc.returncode is set by wait()
        else:
            proc.returncode = os.waitstatus_to_exitcode(status)
            maxrss = rusage.ru_maxrss
            if sys.platform == "darwin":  # bytes on macOS, KiB on Linux
                maxrss //= 1024
        if GNU_TIME and not timed_out:
            # GNU time passes the exit status through; a signal becomes
            # 128 + its number. Both are non-zero, as before.
            try:
                maxrss = int(rss_file.read().strip().splitlines()[-1])
            except (ValueError, IndexError):
                pass  # keep the wait4 figure
        out.seek(0)
        err.seek(0)
        # surrogateescape keeps every byte: invalid UTF-8 bytes become
        # distinct code points instead of all becoming U+FFFD, so two
        # outputs compare equal only if their bytes are equal.
        stderr = err.read().decode("utf-8", errors="surrogateescape")
        return Run(
            exit_code=proc.returncode,
            timed_out=timed_out,
            stdout=out.read().decode("utf-8", errors="surrogateescape"),
            stderr=stderr,
            wall_s=wall,
            max_rss_kb=maxrss,
            out_of_memory=bool(memory_mb) and not timed_out and proc.returncode != 0
                          and OUT_OF_MEMORY_RE.search(stderr) is not None,
        )


# ---------------------------------------------------------------------------
# Normalization: what counts as "the same"
# ---------------------------------------------------------------------------

# The C++ checker prefixes every fatal error with the C++ function and source
# location that raised it. That line is an implementation detail and is not
# compared.
FATAL_LOCATION_RE = re.compile(r"^Fatal failure within .* at .*:\d+$")


def _clean_lines(text):
    # Only "\n" ends a line and only space, tab and "\r" are trimmed. Python's
    # splitlines() and strip() also act on Unicode characters such as U+0085
    # and U+00A0, which would hide differences in exactly those characters.
    lines = [line.rstrip(" \t\r") for line in text.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return lines


STATS_OPTIONS = ("--stats", "--stats-all", "--stats-compact")
# The first line of the statistics Ethos prints after its verdict.
_STATS_START = re.compile(r"^(=+|mkExprCount = \d+)$")
_STATS_COUNTER = re.compile(r"^(\w+) = \d+(us)?$")
_STATS_MAP = re.compile(r"^(ruleCount|progCount|checkTime|mkExpr) = \{ (.*) \}$")
_STATS_ROW = re.compile(r"^\s*(.*): (\d+)(\s.*)?$")
_NUMBER = re.compile(r"\d+(\.\d+)?")


def normalize_stats(lines):
    """The statistics of --stats, --stats-all and --stats-compact as compared.

    Kept: every line's shape, the rules and programs listed, and how many
    times each was used, except a count of 7 digits or more in the rule
    table, which runs into the time after it. Masked as <n>: times, percentages and the counters
    of Ethos's term store (mkExprCount, deleteExprCount, ...), which
    depend on how terms are stored. The rows are sorted by name, since Ethos
    orders them by time."""
    out, rows = [], []

    def flush():
        out.extend(sorted(rows))
        rows.clear()

    for line in lines:
        if m := _STATS_COUNTER.match(line):
            flush()
            out.append(f"{m[1]} = <n>{m[2] or ''}")
        elif m := _STATS_MAP.match(line):
            flush()
            items = m[2].split(", ")
            if m[1] in ("checkTime", "mkExpr"):
                items = [i.rsplit(": ", 1)[0] + ": <n>" for i in items]
            out.append(f"{m[1]} = {{ {', '.join(sorted(items))} }}")
        elif (m := _STATS_ROW.match(line)) and not line.startswith("="):
            # The columns have fixed widths, which a long number fills, and
            # then it runs into the next one: a count of 7 digits into the
            # time, a time of 9 into the next column. So spaces are dropped,
            # and a count that ran into the time (the row goes on with
            # " (<percent>)") is masked with it.
            count, rest = m[2], m[3] or ""
            if rest.lstrip().startswith("("):
                count = "<n>"
            rest = "".join(_NUMBER.sub("<n>", rest).split())
            rows.append(f"{m[1].strip()}: {count} {rest}".rstrip())
        else:
            flush()
            out.append(line)
    flush()
    return out


def normalize(run, args=()):
    """Returns the observable behaviour of a run, as compared by `run`.

    - outcome: "timeout", "correct", "incomplete", "success-other" (exit 0
      without a verdict line) or "error" (any non-zero exit or signal).
      The exact exit code and signal are not compared.
    - stdout: compared only when the outcome is not "error". The C++ checker
      aborts on errors, so stdout buffered at that point is lost.
    - stderr: compared always, without the C++ "Fatal failure within" line.
    - with a --stats option in `args`, the statistics after the verdict are
      compared as normalize_stats describes.
    """
    if run.timed_out:
        return {"outcome": "timeout", "stdout": [], "stderr": []}
    out_lines = _clean_lines(run.stdout)
    err_lines = [
        line
        for line in _clean_lines(run.stderr)
        if not FATAL_LOCATION_RE.match(line)
    ]
    err_lines = _clean_lines("\n".join(err_lines))
    if run.exit_code != 0:
        return {"outcome": "error", "stdout": [], "stderr": err_lines}
    if any(a in STATS_OPTIONS for a in args):
        start = next((i for i, l in enumerate(out_lines) if _STATS_START.match(l)),
                     len(out_lines))
        out_lines = out_lines[:start] + normalize_stats(out_lines[start:])
        verdict = out_lines[start - 1] if start else ""
    else:
        verdict = out_lines[-1] if out_lines else ""
    outcome = verdict if verdict in ("correct", "incomplete") else "success-other"
    return {"outcome": outcome, "stdout": out_lines, "stderr": err_lines}


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Case:
    name: str        # stable identifier, used in reports and the cache
    args: list       # arguments passed to the binary
    cwd: str         # working directory
    path: Path       # main input file
    root: Path       # directory whose contents the case may include
    stdin: Path = None  # file to read standard input from (default: empty)


_help = {}


def binary_help(binary):
    """What `binary --help` prints, to tell which options it has."""
    binary = str(binary)
    if binary not in _help:
        try:
            _help[binary] = subprocess.run(
                [binary, "--help"], capture_output=True, timeout=60
            ).stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            _help[binary] = ""
    return _help[binary]


def signature_args(binary):
    """The options with which `binary` reads a signature (*.eo) given as
    its input file: `--parse-signature` where its --help names that option
    (Ethos since cvc5/ethos#319, which rejects a *.eo input without it),
    and none before. The reference decides, for both binaries."""
    return ["--parse-signature"] if "--parse-signature" in binary_help(binary) else []


def with_signature_args(args, path, sig_args):
    """`args`, a run of the input `path`, with `sig_args` in front when the
    input is a signature (*.eo) and they are not there yet."""
    if Path(path).suffix != ".eo" or all(a in args for a in sig_args):
        return list(args)
    return [*sig_args, *args]


def cmake_test_options(tests_dir):
    """The options tests/CMakeLists.txt runs a regression with, by file name:
    those of `ethos_test_opts(<file> <option>...)`, and the `-DTEST_ARGS=`
    of an `add_test` whose `-DTEST_FILE=` is
    `${CMAKE_CURRENT_LIST_DIR}/<file>` (expect_error.cmake passes it on as a
    CMake list, whose items `;` separates). Regressions not named there
    run without options."""
    path = tests_dir / "CMakeLists.txt"
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8")
    options = {}
    for m in re.finditer(r"^\s*ethos_test_opts\(([^)]*)\)", text, re.M):
        words = m.group(1).split()
        options[words[0]] = words[1:]
    for m in re.finditer(r"\badd_test\((.*?)\n\s*\)", text, re.S):
        body = m.group(1)
        targs = re.search(r'"-DTEST_ARGS=([^"]*)"', body)
        tfile = re.search(r'"-DTEST_FILE=\$\{CMAKE_CURRENT_LIST_DIR\}/([^"$]+)"', body)
        if targs and tfile:
            options[tfile.group(1)] = [a for a in targs.group(1).split(";") if a]
    return options


def regression_cases(tests_dir):
    """Every top-level .eo and .smt2 file of Ethos's tests/ directory, and
    the top-level .cpc and .pf files that tests/CMakeLists.txt runs.

    Run the way tests/CMakeLists.txt runs them: absolute path, working
    directory = repository root, and the options CMakeLists.txt gives the
    file, if any (cmake_test_options), before it; both checkers get them.
    Where CMakeLists.txt gives every *.eo file --parse-signature (its macro
    ethos_sig_opt, since cvc5/ethos#319), so does this.
    Files that are only included by other tests are run on their own too;
    the two checkers must agree on those as well. tests/smtlib holds cvc5
    inputs and is skipped.
    """
    tests_dir = tests_dir.resolve()
    options = cmake_test_options(tests_dir)
    cmake = tests_dir / "CMakeLists.txt"
    cmake_text = cmake.read_text(encoding="utf-8") if cmake.is_file() else ""
    named = set(re.findall(r"[\w.+-]+\.(?:cpc|pf)\b", cmake_text))
    sig_args = ["--parse-signature"] if "ethos_sig_opt" in cmake_text else []
    files = sorted(
        p for p in tests_dir.iterdir()
        if p.is_file() and (p.suffix in (".eo", ".smt2")
                            or (p.suffix in (".cpc", ".pf") and p.name in named))
    )
    return [
        Case(
            name=f"tests/{p.name}",
            args=with_signature_args([*options.get(p.name, []), str(p)], p, sig_args),
            cwd=str(tests_dir.parent),
            path=p,
            root=tests_dir,
        )
        for p in files
    ]


# Ethos's options set to their non-default values (src/state.cpp, Options),
# one at a time and then all together. The --stats options are in
# STATS_OPTION_SETS: their output contains timings, compared masked.
_NON_DEFAULT_OPTIONS = [
    "--no-parse-let",
    "--no-print-dag",
    "--no-rule-sym-table",
    "--no-normalize-dec",
    "--no-normalize-hex",
    "--normalize-num",
    "--require-proof-of-false",
]


def ethos_option_sets(ref_bin):
    """The option sets of --all-option-sets, for the reference `ref_bin`:
    _NON_DEFAULT_OPTIONS and the non-default values of the reference's
    define-fun option, `--reference-define-fun=ho` and `=macro` (since
    cvc5/ethos#322) or `--reference-define-fun-ho` (before), one at a time
    and then all together (where the last value given is the one used),
    except --no-print-dag: with the others, an error message can be
    gigabytes long without dags (1.8 GB on the corpus's
    regress1__auflia__bug330 with --normalize-num), which Ethos takes
    longer than any timeout to print (the fuzzer leaves it out too)."""
    help_text = binary_help(ref_bin)
    options = list(_NON_DEFAULT_OPTIONS)
    if "--reference-define-fun=X" in help_text:
        options += ["--reference-define-fun=ho", "--reference-define-fun=macro"]
    elif "--reference-define-fun-ho" in help_text:
        options.append("--reference-define-fun-ho")
    return [[o] for o in options] + [[o for o in options if o != "--no-print-dag"]]

# The statistics options (--stats-option-sets); see normalize_stats for what
# of their output is compared.
STATS_OPTION_SETS = [["--stats"], ["--stats-all"], ["--stats-compact"],
                     ["--stats-all", "--stats-compact"]]

CLI_DIR = HERE / "cli"

# Command-line cases: (name, arguments, file for standard input). They run
# in cli/, whose files are described in their first lines. Left out:
# --show-config, which prints the checker's own name and version.
CLI_CASES = [
    ("help", ["--help"], None),
    ("help-after-file", ["proof.cpc", "--help"], None),
    ("help-after-unknown-option", ["--bogus", "--help"], None),
    ("trace", ["-t", "state", "proof.cpc"], None),
    ("trace-without-tag", ["-t"], None),
    ("verbose", ["-v", "proof.cpc"], None),
    ("unknown-option", ["--bogus", "proof.cpc"], None),
    ("unknown-option-after-file", ["proof.cpc", "--bogus"], None),
    ("unknown-no-option", ["--no-bogus", "proof.cpc"], None),
    ("option-with-value", ["--normalize-num=true", "proof.cpc"], None),
    ("two-files", ["proof.cpc", "sig.eo"], None),
    ("missing-file", ["missing.cpc"], None),
    ("directory", ["."], None),
    ("empty-file", ["empty.cpc"], None),
    ("signature-only", ["sig.eo"], None),
    ("no-input-empty-stdin", [], None),
    ("stdin", ["--include=sig.eo"], "proof.cpc"),
    ("stdin-error", ["--include=sig.eo"], "proof-bad.cpc"),
    ("stdin-includes", [], "proof-includes.cpc"),
    # 0xFF, and other bytes above 127: Ethos reads a file with an istream of
    # char, so 0xFF is EOF where char is signed (x86-64) and a byte where it
    # is unsigned (arm64), and reads standard input with istream::get, where
    # 0xFF is never EOF.
    ("stdin-ff", ["--include=sig.eo"], "proof-ff.cpc"),
    ("file-ff", ["--include=sig.eo", "proof-ff.cpc"], None),
    ("stdin-high-bytes", ["--include=sig.eo"], "proof-high.cpc"),
    ("file-high-bytes", ["--include=sig.eo", "proof-high.cpc"], None),
    ("without-include", ["proof.cpc"], None),
    ("include", ["--include=sig.eo", "proof.cpc"], None),
    ("include-after-file", ["proof.cpc", "--include=sig.eo"], None),
    ("include-twice", ["--include=sig.eo", "--include=sig.eo", "proof.cpc"], None),
    ("include-and-include-command", ["--include=sig.eo", "proof-includes.cpc"], None),
    ("include-missing", ["--include=missing.eo", "proof.cpc"], None),
    ("include-empty", ["--include=", "proof.cpc"], None),
    ("include-proof", ["--include=proof-includes.cpc", "empty.cpc"], None),
    ("include-error", ["--include=sig.eo", "proof-bad.cpc"], None),
    ("include-then-option", ["--include=sig.eo", "--no-rule-sym-table", "proof.cpc"], None),
    ("include-stats", ["--include=sig.eo", "--stats-all", "proof.cpc"], None),
    ("reference", ["--include=ref-sig.eo", "--reference=ref.smt2", "ref-proof.cpc"], None),
    ("reference-unasserted", ["--include=ref-sig.eo", "--reference=ref.smt2", "ref-bad.cpc"], None),
    ("reference-before-signature", ["--reference=ref.smt2", "--include=ref-sig.eo", "ref-proof.cpc"], None),
    ("reference-twice", ["--include=ref-sig.eo", "--reference=ref.smt2", "--reference=ref.smt2",
                         "ref-proof.cpc"], None),
    ("reference-missing", ["--include=ref-sig.eo", "--reference=missing.smt2", "ref-proof.cpc"], None),
    ("reference-define-fun", ["--include=ref-sig.eo", "--reference-define-fun",
                              "--reference=ref.smt2", "ref-proof.cpc"], None),
    # From standard input the proof is not an included file, so reference
    # checking stays on (for a file it is turned off again; see
    # reference-unasserted).
    ("reference-stdin", ["--include=ref-sig.eo", "--reference=ref.smt2"], "ref-proof.cpc"),
    ("reference-stdin-unasserted", ["--include=ref-sig.eo", "--reference=ref.smt2"],
     "ref-bad.cpc"),
]


def cli_cases(ref_bin):
    """The command-line cases of CLI_CASES, named cli/<name>, and, where
    the reference has --parse-signature, signature-only with it
    (signature-only itself is the error without it)."""
    extra = [("signature-only-parse-signature", [*sig, "sig.eo"], None)
             for sig in [signature_args(ref_bin)] if sig]
    # The reference's define-fun option, with each non-default value
    # (cli/reference-define-fun is the option of older Ethos, unknown now).
    extra += [(f"reference-define-fun{o[len('--reference-define-fun'):]}",
               ["--include=ref-sig.eo", o, "--reference=ref.smt2", "ref-proof.cpc"], None)
              for [o] in ethos_option_sets(ref_bin)[:-1]
              if o.startswith("--reference-define-fun")]
    return [
        Case(
            name=f"cli/{name}",
            args=args,
            cwd=str(CLI_DIR),
            path=CLI_DIR / (stdin or "sig.eo"),
            root=CLI_DIR,
            stdin=CLI_DIR / stdin if stdin else None,
        )
        for name, args, stdin in [*CLI_CASES, *extra]
    ]


def bignum_cases(work, sig_args=()):
    """The large-number cases of bignum.py, generated into <work>/bignum
    and named bignum/<file>."""
    import bignum
    return [
        Case(name=f"bignum/{p.name}",
             args=with_signature_args([str(p)], p, sig_args), cwd=str(p.parent),
             path=p, root=p.parent)
        for p in bignum.generate(Path(work) / "bignum")
    ]


def with_options(case, options):
    """The case run with `options` before its input file."""
    if not options:
        return case
    return dataclasses.replace(
        case,
        name=f"{case.name} [{' '.join(options)}]",
        args=[*options, *case.args],
    )


def corpus_cases(corpus_dir):
    """The proofs of a corpus, named `<corpus directory>/<proof file>` so that
    two corpora can be compared in one run without clashing names. A proof
    whose MANIFEST.json entry has `ethos_args` is run with them, before the
    file, by both binaries (see ethos_proof_args)."""
    corpus_dir = corpus_dir.resolve()
    proofs = sorted((corpus_dir / "proofs").glob("*.cpc"))
    ethos_args = {}
    manifest = corpus_dir / "MANIFEST.json"
    if manifest.is_file():
        for entry in json.loads(manifest.read_text()).get("proofs", []):
            ethos_args[entry["proof"]] = entry.get("ethos_args", [])
    return [
        Case(
            name=f"{corpus_dir.name}/{p.name}",
            args=[*ethos_args.get(p.name, []), str(p)],
            cwd=str(corpus_dir),
            path=p,
            root=corpus_dir,
        )
        for p in proofs
    ]


# ---------------------------------------------------------------------------
# Reference cache
# ---------------------------------------------------------------------------


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_root_fingerprints = {}


def root_fingerprint(root):
    """Cheap fingerprint of every file a case could include."""
    if root not in _root_fingerprints:
        h = hashlib.sha256()
        for p in sorted(root.rglob("*")):
            if p.is_file():
                st = p.stat()
                h.update(f"{p.relative_to(root)}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
        _root_fingerprints[root] = h.hexdigest()
    return _root_fingerprints[root]


def cache_key(ref_sha, case, timeout):
    parts = [ref_sha, case.name, " ".join(case.args), case.cwd,
             sha256_file(case.path), root_fingerprint(case.root), str(timeout),
             MEASUREMENT]
    if case.stdin is not None:
        parts.append("stdin:" + sha256_file(case.stdin))
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


class RefCache:
    """The reference's results, one gzipped JSON file per entry:
    `<dir>/<first two hex digits of the key>/<key>.json.gz`.

    `get` reads only the entry asked for, so a run's memory does not grow
    with the cache (the single `ref-cache.json` it replaces was read and
    written whole on every run: at 8 GB, a run with the cache did not fit
    in the gates' memory cap). `put` writes the entry at once, through a
    temporary file and a rename, so a run that is stopped keeps what it
    has done, and concurrent runs never read half an entry. Entries of
    reference binaries no longer used are not removed: delete the
    directory to start again."""

    def __init__(self, path):
        if path and path.exists() and not path.is_dir():
            # Most likely the single-file cache of an older harness.
            print(f"warning: {path} is a file, not a cache directory (an older "
                  f"harness's cache?); running without a cache", file=sys.stderr)
            path = None
        self.path = path

    def entry(self, key):
        return self.path / key[:2] / f"{key}.json.gz"

    def get(self, key):
        if not self.path:
            return None
        try:
            with gzip.open(self.entry(key), "rt", encoding="utf-8",
                           errors="surrogateescape") as f:
                return Run(**json.load(f))
        except (OSError, ValueError, TypeError, EOFError):
            return None   # missing, unreadable or of an older format

    def put(self, key, run):
        if not self.path:
            return
        path = self.entry(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as raw, \
                    gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as f:
                f.write(json.dumps(dataclasses.asdict(run))
                        .encode("utf-8", "surrogateescape"))
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


# A run killed by SIGKILL that run_binary's timer did not kill was killed
# from outside: by the kernel's OOM killer when a memory cap (such as the
# systemd scope of pathos's scripts/difftest) is reached, or by hand. Its
# result depends on what else was running, so it is not the reference's
# answer and is not cached. Through GNU time the signal shows as 128 + 9.
SIGKILL_NUMBER = 9


def killed_from_outside(run):
    return not run.timed_out and (
        run.exit_code == -SIGKILL_NUMBER
        or (GNU_TIME and run.exit_code == 128 + SIGKILL_NUMBER))


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------


def compare(ref, cand):
    """Returns the list of aspects in which two normalized runs differ."""
    diffs = []
    if ref["outcome"] != cand["outcome"]:
        diffs.append("outcome")
    if ref["stderr"] != cand["stderr"]:
        diffs.append("stderr")
    if ref["stdout"] != cand["stdout"]:
        diffs.append("stdout")
    return diffs


REPORT_MAX_LINES = 1000   # per stream and side, in the JSON report
REPORT_MAX_CHARS = 2000   # per line


def report_form(n):
    """A normalized output as stored in the JSON report: at most
    REPORT_MAX_LINES lines per stream, each cut to REPORT_MAX_CHARS
    characters. A cut stream has its full line count in `<stream>_lines`.
    Only the report is cut; comparisons always use the whole output."""
    out = {"outcome": n["outcome"]}
    for stream in ("stdout", "stderr"):
        lines = n[stream]
        kept = [l if len(l) <= REPORT_MAX_CHARS else l[:REPORT_MAX_CHARS] + " ..."
                for l in lines[:REPORT_MAX_LINES]]
        out[stream] = kept
        if len(lines) > REPORT_MAX_LINES or any(len(l) > REPORT_MAX_CHARS for l in lines):
            out[f"{stream}_lines"] = len(lines)
            out[f"{stream}_truncated"] = True
    return out


def describe_diff(case_name, ref, cand, diffs):
    lines = [f"--- {case_name}: differs in {', '.join(diffs)}"]
    lines.append(f"    outcome: reference={ref['outcome']} candidate={cand['outcome']}")
    for stream in ("stderr", "stdout"):
        if stream in diffs:
            udiff = difflib.unified_diff(
                ref[stream], cand[stream],
                fromfile=f"reference {stream}", tofile=f"candidate {stream}",
                lineterm="", n=2,
            )
            for i, line in enumerate(udiff):
                if i >= 40:
                    lines.append("    ... (diff truncated; see the JSON report)")
                    break
                lines.append("    " + printable(line[:300]))
    return "\n".join(lines)


def printable(text):
    """Shows bytes that are not valid UTF-8 as \\xNN, and non-printable
    characters such as U+00A0 as \\xNN or \\uNNNN, so that they can be printed
    and told apart."""
    text = text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    return "".join(
        c if c.isprintable() or c == "\t" else c.encode("unicode_escape").decode("ascii")
        for c in text
    )


def cmd_run(args):
    ref_bin = Path(args.ref).resolve()
    cand_bin = Path(args.cand).resolve()
    for b in (ref_bin, cand_bin):
        if not os.access(b, os.X_OK):
            sys.exit(f"error: {b} is not an executable")

    cases = []
    if args.tests:
        cases += regression_cases(Path(args.tests))
    for corpus in args.corpus or []:
        cases += corpus_cases(Path(corpus))
    option_sets = [[]]
    if args.all_option_sets:
        option_sets += ethos_option_sets(ref_bin)
    if args.stats_option_sets:
        option_sets += STATS_OPTION_SETS
    option_sets += [shlex.split(o) for o in args.options or []]
    cases = [with_options(c, opts) for c in cases for opts in option_sets]
    if args.cli:
        cases += cli_cases(ref_bin)   # not run under the option sets
    if args.bignum:
        cases += bignum_cases(DEFAULT_WORK, signature_args(ref_bin))   # nor these
    if args.filter:
        rx = re.compile(args.filter)
        cases = [c for c in cases if rx.search(c.name)]
    if not cases:
        sys.exit("error: no cases (give --tests, --corpus, --cli or --bignum)")

    disable_core_dumps()

    # Options given to the candidate only, before each case's arguments.
    cand_options = [o for opts in args.cand_options or [] for o in shlex.split(opts)]

    ref_sha = sha256_file(ref_bin)
    cache = RefCache(None if args.no_cache else Path(args.cache))
    old_cache = DEFAULT_WORK / "ref-cache.json"
    if (not args.no_cache and not args.quiet and old_cache.is_file()
            and Path(args.cache).resolve() == (DEFAULT_WORK / "ref-cache").resolve()):
        print(f"note: {old_cache} ({old_cache.stat().st_size >> 20} MiB) is no "
              f"longer read (the cache is now {args.cache}); delete it",
              file=sys.stderr)

    def work(case):
        key = cache_key(ref_sha, case, args.timeout)
        ref_run = cache.get(key)
        cached = ref_run is not None
        if not cached:
            ref_run = run_binary(ref_bin, case.args, case.cwd, args.timeout, case.stdin)
        cand_run = run_binary(cand_bin, [*cand_options, *case.args], case.cwd,
                              args.timeout, case.stdin)
        return case, key, ref_run, cached, cand_run

    results = []
    killed = []
    accepted_run = load_accepted_run()
    accepted = []
    started = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(work, c) for c in cases]
        for i, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            case, key, ref_run, cached, cand_run = fut.result()
            if not cached and not ref_run.timed_out:
                if killed_from_outside(ref_run):
                    killed.append(f"{case.name} (reference)")
                else:
                    cache.put(key, ref_run)
            if killed_from_outside(cand_run):
                killed.append(f"{case.name} (candidate)")
            ref_n = normalize(ref_run, case.args)
            cand_n = normalize(cand_run, case.args)
            diffs = compare(ref_n, cand_n)
            entry = accepted_run.get(case.name)
            if diffs and entry and is_accepted(entry, ref_n, cand_n):
                accepted.append(case.name)
                diffs = []
            results.append((case, ref_run, cand_run, ref_n, cand_n, diffs))
            if not args.quiet and sys.stderr.isatty():
                print(f"\r{i}/{len(cases)}", end="", file=sys.stderr, flush=True)
    if not args.quiet and sys.stderr.isatty():
        print("\r", end="", file=sys.stderr)
    if killed:
        print(f"warning: {len(killed)} runs killed by SIGKILL from outside the "
              "harness (a memory cap?); their results are not the checkers' "
              "and the reference's are not cached: "
              + ", ".join(sorted(killed)), file=sys.stderr)
    results.sort(key=lambda r: r[0].name)
    elapsed = time.monotonic() - started

    differing = [r for r in results if r[5]]
    shown = differing if args.show_all else differing[: args.show]
    for case, _, _, ref_n, cand_n, diffs in shown:
        print(describe_diff(case.name, ref_n, cand_n, diffs))
    if len(shown) < len(differing):
        print(f"... {len(differing) - len(shown)} more differing cases "
              f"(use --show-all or read the JSON report)")

    # Summary
    by_outcome = {}
    for _, _, _, ref_n, _, _ in results:
        by_outcome[ref_n["outcome"]] = by_outcome.get(ref_n["outcome"], 0) + 1
    print()
    print(f"cases: {len(results)}  same: {len(results) - len(differing)}  "
          f"different: {len(differing)}  ({elapsed:.1f} s)")
    if accepted:
        print(f"of the same: {len(accepted)} accepted differences on {PLATFORM} "
              f"({ACCEPTED_RUN_FILE.name}): {', '.join(sorted(accepted))}")
    print("reference outcomes: " +
          ", ".join(f"{k} {v}" for k, v in sorted(by_outcome.items())))

    # Performance, over cases where both checkers succeeded the same way
    both_ok = [r for r in results
               if not r[5] and r[3]["outcome"] in ("correct", "incomplete")]
    if both_ok:
        rt = sum(r[1].wall_s for r in both_ok)
        ct = sum(r[2].wall_s for r in both_ok)
        rm = max(r[1].max_rss_kb for r in both_ok)
        cm = max(r[2].max_rss_kb for r in both_ok)
        print(f"time over {len(both_ok)} agreeing successful cases: "
              f"reference {rt:.2f} s, candidate {ct:.2f} s "
              f"({100 * ct / rt if rt else 0:.0f}%)")
        print(f"largest peak memory: reference {rm / 1024:.1f} MiB, "
              f"candidate {cm / 1024:.1f} MiB")
        if WINDOWS:
            print("note: peak memory is not measured on Windows")
        elif not GNU_TIME:
            print("note: GNU time not found; peak memory includes the "
                  "harness's own Python process (about 30 MiB)")
        if args.jobs > 1:
            print("note: timings with --jobs > 1 are noisy; use --jobs 1 "
                  "--no-cache to compare speed")

    if args.report:
        report = {
            "reference": str(ref_bin),
            "reference_sha256": ref_sha,
            "candidate": str(cand_bin),
            "timeout_s": args.timeout,
            "measurement": MEASUREMENT,
            "cases": [
                {
                    "name": case.name,
                    "args": case.args,
                    "stdin": str(case.stdin) if case.stdin else None,
                    "cwd": case.cwd,
                    "differs_in": diffs,
                    "reference": {**report_form(ref_n), "exit_code": ref_run.exit_code,
                                  "wall_s": round(ref_run.wall_s, 4),
                                  "max_rss_kb": ref_run.max_rss_kb},
                    "candidate": {**report_form(cand_n), "exit_code": cand_run.exit_code,
                                  "wall_s": round(cand_run.wall_s, 4),
                                  "max_rss_kb": cand_run.max_rss_kb},
                }
                for case, ref_run, cand_run, ref_n, cand_n, diffs in results
            ],
        }
        Path(args.report).write_text(json.dumps(report, indent=1))
        print(f"report: {args.report}")

    return 1 if differing else 0


# ---------------------------------------------------------------------------
# build-ref
# ---------------------------------------------------------------------------


def cmd_build_ref(args):
    repo = Path(args.repo).resolve()
    rev = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", args.rev + "^{commit}"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    out = Path(args.out).resolve() / rev[:12]
    binary = out / "build" / "src" / f"ethos{EXE}"
    if binary.exists() and not args.force:
        print(binary)
        if args.eoc:
            print(build_ref_eoc(out, args.jobs))
        return 0
    if out.exists():
        shutil.rmtree(out)
    src = out / "src"
    src.mkdir(parents=True)
    # git archive keeps the reference source independent of the working tree
    # and registers no worktree.
    archive = subprocess.run(
        ["git", "-C", str(repo), "archive", "--format=tar", rev],
        check=True, capture_output=True,
    ).stdout
    with tempfile.TemporaryFile() as f:
        f.write(archive)
        f.seek(0)
        with tarfile.open(fileobj=f) as tar:
            tar.extractall(src, filter="data")
    build = out / "build"
    subprocess.run(
        ["cmake", "-S", str(src), "-B", str(build), "-DCMAKE_BUILD_TYPE=Release"],
        check=True, stdout=subprocess.DEVNULL, env=cmake_env(),
    )
    subprocess.run(
        ["cmake", "--build", str(build), "--target", "ethos", "-j", str(args.jobs)],
        check=True, stdout=subprocess.DEVNULL, env=cmake_env(),
    )
    (out / "REVISION").write_text(rev + "\n")
    print(binary)
    if args.eoc:
        print(build_ref_eoc(out, args.jobs))
    return 0


def build_ref_eoc(out, jobs):
    """Builds ethos-eoc (Ethos with its compiler plugins, plugins/) of the
    reference in <out>/build-eoc. The build also compiles eoc's semantics
    configuration into <out>/src/tools/eoc/out; eoc.py leaves that out of
    the source tree it copies for each run."""
    binary = out / "build-eoc" / f"ethos-eoc{EXE}"
    if binary.exists():
        return binary
    subprocess.run(
        ["cmake", "-S", str(out / "src" / "plugins"), "-B", str(out / "build-eoc"),
         "-DCMAKE_BUILD_TYPE=Release"],
        check=True, stdout=subprocess.DEVNULL, env=cmake_env(),
    )
    subprocess.run(
        ["cmake", "--build", str(out / "build-eoc"), "--target", "ethos-eoc",
         "-j", str(jobs)],
        check=True, stdout=subprocess.DEVNULL, env=cmake_env(),
    )
    return binary


# ---------------------------------------------------------------------------
# gen-proofs
# ---------------------------------------------------------------------------

def export_tree(repo, rev, subpath, dest):
    """Writes `subpath` of `repo` at `rev` to `dest` (replacing it)."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    archive = subprocess.run(
        ["git", "-C", str(repo), "archive", "--format=tar", rev, subpath],
        check=True, capture_output=True,
    ).stdout
    with tempfile.TemporaryFile() as f:
        f.write(archive)
        f.seek(0)
        with tarfile.open(fileobj=f) as tar:
            for member in tar.getmembers():
                member.name = member.name[len(subpath):].lstrip("/")
                if member.name:
                    tar.extract(member, dest, filter="data")


UNSAT_STATUS_RE = re.compile(r"set-info\s*:status\s*(sat|unsat)")


def read_directives(path):
    """Parses the metadata comments of a cvc5 regression, as cvc5's
    test/regress/cli/run_regression.py does."""
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    expect, command_lines, requires, disabled = [], [], [], []
    for line in text.splitlines():
        if not line.startswith(";"):
            continue
        line = line[1:].lstrip()
        if line.startswith("EXPECT:"):
            expect.append(line[len("EXPECT:"):].strip())
        elif line.startswith("COMMAND-LINE:"):
            command_lines.append(line[len("COMMAND-LINE:"):].strip())
        elif line.startswith("REQUIRES:"):
            requires.append(line[len("REQUIRES:"):].strip())
        elif line.startswith("DISABLE-TESTER:"):
            disabled.append(line[len("DISABLE-TESTER:"):].strip())
    expected = "\n".join(expect).strip()
    if not expected:
        expected = "\n".join(UNSAT_STATUS_RE.findall(text))
    return {"expected": expected, "command_lines": command_lines,
            "requires": requires, "disabled": disabled}


def ethos_proof_args(cvc5_args, text):
    """The options Ethos needs to check the proof of a benchmark that cvc5 ran
    with `cvc5_args`, as cvc5's CPC tester gives them
    (get_ethos_max_code_point_args in test/regress/cli/run_regression.py,
    since cvc5/cvc5#13193): with --strings-alpha-card=N, on the command line
    or by a set-option command of the benchmark (which wins, as it runs
    after the command line), the CPC signature's eo::max_code_point must be
    N-1, so Ethos is given --max-code-point=N-1. Not for N below 128 (Ethos
    refuses it, and cvc5 then prints no step that depends on it) or for the
    default, 196608."""
    card = None
    for i, arg in enumerate(cvc5_args):
        if arg.startswith("--strings-alpha-card="):
            card = arg[len("--strings-alpha-card="):]
        elif arg == "--strings-alpha-card" and i + 1 < len(cvc5_args):
            card = cvc5_args[i + 1]
    content = re.sub(r";.*", "", text)
    set_options = re.findall(
        r"\(\s*set-option\s+:strings-alpha-card\s+\"?(\d+)\"?\s*\)", content)
    if set_options:
        card = set_options[-1]
    if card is None or not card.isdigit():
        return []
    card = int(card)
    if card < 128 or card == 196608:
        return []
    return [f"--max-code-point={card - 1}"]


def candidate_benchmarks(regress_dir, levels):
    """Benchmarks the cvc5 CPC tester would run, grouped by directory."""
    groups = {}
    for level in levels:
        base = regress_dir / level
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.smt2")):
            d = read_directives(p)
            if d is None or d["expected"] != "unsat":
                continue
            if "proof" in d["disabled"] or "cpc" in d["disabled"]:
                continue
            if d["requires"]:
                continue  # needs optional cvc5 features; skip rather than guess
            groups.setdefault(str(p.parent.relative_to(regress_dir)), []).append((p, d))
    return groups


def round_robin(groups):
    """Interleaves groups so that a prefix of the result spans all of them."""
    queues = [list(v) for _, v in sorted(groups.items())]
    while queues:
        for q in list(queues):
            yield q.pop(0)
            if not q:
                queues.remove(q)


def cmd_gen_proofs(args):
    cvc5 = Path(args.cvc5).resolve()
    cvc5_src = Path(args.cvc5_src).resolve()
    out = Path(args.out).resolve()
    version = subprocess.run([str(cvc5), "--version"], capture_output=True,
                             text=True).stdout.splitlines()[0]
    rev = args.cvc5_rev
    if rev is None:
        m = re.search(r"\[git ([0-9a-f]+)", version)
        if not m:
            sys.exit("error: cannot read the git revision from "
                     f"`{cvc5} --version`; pass --cvc5-rev")
        rev = m.group(1)
    full_rev = subprocess.run(
        ["git", "-C", str(cvc5_src), "rev-parse", "--verify", rev + "^{commit}"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()

    # The CPC signature and the benchmarks, both frozen at the revision the
    # cvc5 binary was built from, whatever the checkout has checked out.
    sig = out / "cpc"
    export_tree(cvc5_src, full_rev, "proofs/eo/cpc", sig)
    regress = out / ".benchmarks"
    export_tree(cvc5_src, full_rev, "test/regress/cli", regress)

    proofs_dir = out / "proofs"
    if proofs_dir.exists():
        shutil.rmtree(proofs_dir)
    proofs_dir.mkdir(parents=True)
    groups = candidate_benchmarks(regress, args.levels.split(","))
    total = sum(len(v) for v in groups.values())
    print(f"{total} unsat benchmarks in {len(groups)} directories; "
          f"generating up to {args.limit} proofs", file=sys.stderr)

    def generate(item):
        bench, d = item
        name = str(bench.relative_to(regress)).replace("/", "__")
        # Not ".eo": Ethos treats *.eo files as signatures, where `let` is
        # not built in (src/main.cpp). cvc5's own tester uses no suffix.
        name = name[: -len(".smt2")] + ".cpc"
        extra = shlex.split(d["command_lines"][0]) if d["command_lines"] else []
        cvc5_args = ["--dump-proofs", "--proof-print-conclusion", *extra]
        run = run_binary(cvc5, [*cvc5_args, bench.name], str(bench.parent),
                         args.timeout)
        body = run.stdout
        if (run.timed_out or run.exit_code != 0
                or not body.startswith("unsat\n(\n") or not body.endswith("\n)\n")):
            return None
        body = body[len("unsat\n(\n"):-len("\n)\n")]
        if "step" not in body and "assume" not in body:
            return None
        if len(body) < args.min_bytes:
            return None
        ethos_args = ethos_proof_args(
            extra, bench.read_text(errors="replace"))
        header = (f"; generated by difftest.py gen-proofs\n"
                  f"; benchmark: {bench.relative_to(regress)}\n"
                  f"; cvc5: {version}\n"
                  f"; cvc5 args: {shlex.join(cvc5_args)}\n"
                  + (f"; ethos args: {shlex.join(ethos_args)}\n"
                     if ethos_args else "") +
                  f"(include \"../cpc/Cpc.eo\")\n"
                  f"(include \"../cpc/expert/CpcExpert.eo\")\n")
        (proofs_dir / name).write_text(header + body + "\n")
        entry = {"proof": name, "benchmark": str(bench.relative_to(regress)),
                 "cvc5_args": cvc5_args, "bytes": len(body)}
        if ethos_args:
            entry["ethos_args"] = ethos_args
        return entry

    made = []
    items = round_robin(groups)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        pending = set()
        exhausted = False
        while True:
            # Keep enough work in flight to reach the limit even if some
            # benchmarks yield no proof.
            while not exhausted and len(pending) < args.jobs * 2 \
                    and len(made) + len(pending) < args.limit:
                try:
                    pending.add(pool.submit(generate, next(items)))
                except StopIteration:
                    exhausted = True
            if not pending:
                break
            done, pending = concurrent.futures.wait(
                pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for fut in done:
                r = fut.result()
                if r and len(made) < args.limit:
                    made.append(r)
                    if sys.stderr.isatty():
                        print(f"\r{len(made)} proofs", end="", file=sys.stderr,
                              flush=True)
    if sys.stderr.isatty():
        print(file=sys.stderr)
    made.sort(key=lambda r: r["proof"])
    manifest = {
        "cvc5": version,
        "cvc5_binary": str(cvc5),
        "cvc5_revision": full_rev,
        "levels": args.levels,
        "min_bytes": args.min_bytes,
        "timeout_s": args.timeout,
        "proofs": made,
    }
    (out / "MANIFEST.json").write_text(json.dumps(manifest, indent=1))
    shutil.rmtree(regress)
    print(f"wrote {len(made)} proofs to {proofs_dir}")
    return 0


# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="compare a reference and a candidate binary")
    p.add_argument("--ref", required=True, help="reference ethos binary")
    p.add_argument("--cand", required=True, help="candidate binary")
    p.add_argument("--tests", help="Ethos tests/ directory (regressions)")
    p.add_argument("--corpus", action="append",
                   help="proof corpus made by gen-proofs (repeatable)")
    p.add_argument("--filter", help="only cases whose name matches this regex "
                                    "(option variants end in ' [<options>]')")
    p.add_argument("--options", action="append", metavar="OPTS",
                   help="also run every case with these options, e.g. "
                        "'--no-print-dag' (repeatable)")
    p.add_argument("--all-option-sets", action="store_true",
                   help="also run every case with each option set of "
                        "ethos_option_sets (README, \"Option variants\")")
    p.add_argument("--stats-option-sets", action="store_true",
                   help="also run every case with each option set in "
                        "STATS_OPTION_SETS")
    p.add_argument("--cand-options", action="append", metavar="OPTS",
                   help="options given to the candidate only, before each "
                        "case's arguments, e.g. '--snapshot=cpc.snap' "
                        "(repeatable); the reference runs without them")
    p.add_argument("--cli", action="store_true",
                   help="also run the command-line cases of CLI_CASES")
    p.add_argument("--bignum", action="store_true",
                   help="also run the large-number arithmetic cases of bignum.py")
    p.add_argument("--jobs", "-j", type=int, default=os.cpu_count() or 1)
    p.add_argument("--timeout", type=float, default=120.0,
                   help="seconds per binary per case (default 120)")
    p.add_argument("--report", help="write a JSON report here")
    p.add_argument("--show", type=int, default=20,
                   help="print at most this many differing cases (default 20)")
    p.add_argument("--show-all", action="store_true")
    p.add_argument("--cache", default=str(DEFAULT_WORK / "ref-cache"),
                   help="reference results cache, a directory "
                        "(default work/ref-cache)")
    p.add_argument("--no-cache", action="store_true",
                   help="always rerun the reference")
    p.add_argument("--quiet", "-q", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("build-ref", help="build a reference binary")
    p.add_argument("rev", help="git revision, e.g. origin/main or 9217112f")
    p.add_argument("--repo", default=str(HERE.parent.parent),
                   help="Ethos repository (default: this one)")
    p.add_argument("--out", default=str(DEFAULT_WORK / "ref"))
    p.add_argument("--jobs", "-j", type=int, default=os.cpu_count() or 1)
    p.add_argument("--force", action="store_true", help="rebuild if present")
    p.add_argument("--eoc", action="store_true",
                   help="also build ethos-eoc (for the eoc subcommand)")
    p.set_defaults(func=cmd_build_ref)

    p = sub.add_parser("gen-proofs", help="generate a cvc5 proof corpus")
    p.add_argument("--cvc5", required=True, help="cvc5 binary")
    p.add_argument("--cvc5-src", required=True,
                   help="cvc5 git checkout containing the binary's revision")
    p.add_argument("--cvc5-rev",
                   help="revision for the CPC signature (default: read from "
                        "cvc5 --version)")
    p.add_argument("--out", default=str(DEFAULT_WORK / "corpus"))
    p.add_argument("--levels", default="regress0,regress1",
                   help="comma-separated regression levels")
    p.add_argument("--limit", type=int, default=400)
    p.add_argument("--min-bytes", type=int, default=0,
                   help="keep only proofs at least this large, e.g. 1000000 "
                        "for a corpus of large proofs (default 0)")
    p.add_argument("--timeout", type=float, default=30.0,
                   help="seconds per cvc5 run (default 30)")
    p.add_argument("--jobs", "-j", type=int, default=os.cpu_count() or 1)
    p.set_defaults(func=cmd_gen_proofs)

    import fuzz  # differential fuzzing: fuzz.py, next to this file
    fuzz.add_parsers(sub, sys.modules[__name__])
    import eoc  # the Eunoia compiler: eoc.py, next to this file
    eoc.add_parsers(sub, sys.modules[__name__])

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
