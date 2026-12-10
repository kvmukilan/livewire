#!/usr/bin/env python3
"""Record the native check bundle that the software-lab stable gate binds.

Runs each automated check against a frozen candidate checkout, keeps the
command, exit code, times and full log of every check, and writes a
checks.json that lists every evidence file with its SHA-256. The script lives
outside cmd/, internal/ and scripts/ so that adding or changing it never
alters the qualification source digest of a candidate.
"""

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

# The stable gate refuses a bundle unless every one of these passed.
REQUIRED = ["build", "vet", "test", "race", "dashboard", "corpus", "protocol-faults", "recovery-cleanup"]
TEXT_SUFFIXES = {".json", ".jsonl", ".log", ".txt"}
MAX_OTHER_BYTES = 1 << 20


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, value):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2)
        handle.write("\n")


def source_digest(src, env):
    """Ask the candidate's own tooling for its digest, so the rule is its rule."""
    with tempfile.TemporaryDirectory() as scratch:
        target = os.path.join(scratch, "manifest.json")
        subprocess.run(["go", "run", "./scripts/qualify", "init", target], cwd=src, env=env, check=True,
                       stdout=subprocess.DEVNULL)
        with open(target, encoding="utf-8") as handle:
            return json.load(handle)["sourceDigest"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--src", required=True, help="clean checkout of the candidate commit")
    parser.add_argument("--out", required=True, help="new, empty evidence directory")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--digest", required=True, help="expected qualification source digest")
    parser.add_argument("--platform", required=True, choices=["windows-amd64", "linux-amd64"])
    args = parser.parse_args()

    src = str(pathlib.Path(args.src).resolve())
    out = pathlib.Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, GOTOOLCHAIN="local")

    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src, check=True, capture_output=True, text=True).stdout.strip()
    if head != args.commit:
        sys.exit(f"checkout is {head}, expected {args.commit}")
    digest = source_digest(src, env)
    if digest != args.digest:
        sys.exit(f"source digest is {digest}, expected {args.digest}")

    go_env = json.loads(subprocess.run(["go", "env", "-json", "GOOS", "GOARCH", "GOAMD64", "GOFLAGS", "GOEXPERIMENT"],
                                       cwd=src, env=env, check=True, capture_output=True, text=True).stdout)
    go_version = subprocess.run(["go", "version"], cwd=src, env=env, check=True, capture_output=True, text=True).stdout.strip()
    write_json(out / "launch.json", {
        "sourceDigest": digest, "commit": args.commit, "platform": args.platform, "started": now(),
        "goEnvironment": go_env, "goVersion": go_version,
        "runner": {"hosted": os.environ.get("GITHUB_ACTIONS") == "true", "image": os.environ.get("ImageOS", ""),
                   "run": os.environ.get("GITHUB_RUN_ID", ""), "attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "")},
    })

    task = ["go", "run", "./scripts/task"]
    checks = [
        ("build", task + ["build"]),
        ("vet", task + ["vet"]),
        ("test", task + ["test"]),
        ("dashboard", task + ["dashboard"]),
        ("python-tests", task + ["python-tests"]),
        ("lint", task + ["lint"]),
        ("race", task + ["race"]),
        ("shuffle", task + ["shuffle"]),
        ("fuzz", task + ["fuzz"]),
        ("cover", task + ["cover"]),
        ("corpus", ["go", "run", "./scripts/qualify", "corpus", "-output", str(out / "corpus")]),
        ("protocol-faults", ["go", "test", "-count=1", "./cmd/livewire", "./internal/tlsreplay", "./internal/secureexec", "./internal/replayintent"]),
        ("recovery-cleanup", ["go", "test", "-count=1", "./internal/runstate", "./internal/replay"]),
        ("benchmark", ["go", "run", "./scripts/qualify", "benchmark", "-output", str(out / "benchmark")]),
    ]
    if args.platform == "windows-amd64":
        checks.append(("compare-releases", task + ["compare-releases", "-output", str(out / "release-comparison")]))

    results = {}
    for name, command in checks:
        print(f"==> {name}: {' '.join(command)}", flush=True)
        started = now()
        with open(out / f"{name}.log", "wb") as log:
            code = subprocess.run(command, cwd=src, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        after = source_digest(src, env)
        write_json(out / f"{name}.json", {
            "command": command, "started": started, "finished": now(), "exitCode": code,
            "sourceDigest": digest, "sourceDigestAfter": after, "platform": args.platform,
        })
        results[name] = code == 0 and after == digest
        print(f"==> {name}: {'passed' if results[name] else 'FAILED'} (exit {code})", flush=True)
        if not results[name]:
            with open(out / f"{name}.log", "rb") as log:
                sys.stdout.write(log.read()[-6000:].decode("utf-8", "replace"))
                sys.stdout.flush()

    # Keep text records; drop large generated binaries and captures, and say so.
    omitted = []
    for path in sorted(p for p in out.rglob("*") if p.is_file()):
        if path.suffix.lower() not in TEXT_SUFFIXES and path.stat().st_size > MAX_OTHER_BYTES:
            omitted.append({"path": path.relative_to(out).as_posix(), "bytes": path.stat().st_size, "sha256": sha256(path)})
            path.unlink()
    write_json(out / "omitted.json", {"reason": "generated files over 1 MiB that are not text records", "files": omitted})

    passed = all(results.get(name) for name in REQUIRED)
    write_json(out / "completed.json", {
        "sourceDigest": digest, "commit": args.commit, "platform": args.platform, "finished": now(),
        "passed": passed, "requiredChecks": REQUIRED, "failedChecks": sorted(n for n, ok in results.items() if not ok),
    })
    evidence = [{"path": p.relative_to(out).as_posix(), "sha256": sha256(p)}
                for p in sorted(out.rglob("*")) if p.is_file() and p.name != "checks.json"]
    write_json(out / "checks.json", {"sourceDigest": digest, "platform": args.platform, "checks": results, "evidence": evidence})
    print(json.dumps(results, indent=2))
    if not passed:
        sys.exit("a required check failed")


if __name__ == "__main__":
    main()
