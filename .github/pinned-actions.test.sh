#!/usr/bin/env bash
# What .github/pinned-actions.sh has to let through and to refuse, each
# case in a throwaway .github/ of its own.
#
#   .github/pinned-actions.test.sh
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -I - "$PWD/pinned-actions.sh" <<'PYTHON'
import os
import shutil
import subprocess
import sys
import tempfile

script = sys.argv[1]
sha = "0123456789abcdef0123456789abcdef01234567"
digest = "sha256:" + "ab" * 32
good = f"owner/action@{sha}"
workflow = ".github/workflows/ci.yml"


def job(body):
    return "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n" + body


def step(text):
    return job(f"    steps:\n      - {text}\n")


def composite(text):
    return f"runs:\n  using: composite\n  steps:\n    - {text}\n"


def checkout(extra, uses):
    return job(
        f"    steps:\n      - uses: actions/checkout@{sha}\n        with:\n{extra}"
        f"      - uses: {uses}\n"
    )


passes = {
    "a commit": step(f"uses: {good}"),
    "a commit and its version": step(f"uses: {good} # v1.2.3"),
    "a quoted commit": step(f'uses: "{good}"'),
    "a commit on the next line": step(f"uses:\n          {good}"),
    "a commit in a flow mapping": step(f"{{uses: {good}}}"),
    "an image by digest": step(f"uses: docker://alpine@{digest}"),
    "a container and a service by digest": job(
        f"    container: node@{digest}\n    services:\n      db:\n        image: postgres@{digest}\n"
    ),
    "a local action": {
        workflow: step("uses: ./.github/actions/x"),
        ".github/actions/x/action.yml": composite(f"uses: {good}"),
    },
    "a local action under the folder of the checkout": {
        workflow: checkout("          path: repo\n", "./repo/.github/actions/x"),
        ".github/actions/x/action.yml": composite(f"uses: {good}"),
    },
    "a local reusable workflow": {
        workflow: "on: push\njobs:\n  a:\n    uses: ./.github/workflows/b.yml\n",
        ".github/workflows/b.yml": step(f"uses: {good}"),
    },
}

# Each with a piece of the message, so that no case passes on a crash.
refused = {
    "a tag": (step("uses: owner/action@v1"), "not pinned"),
    "a tag after two spaces": (step("uses:  owner/action@v1"), "not pinned"),
    "a quoted key": (step('"uses": owner/action@v1'), "not pinned"),
    "a tag on the next line": (step("uses:\n          owner/action@v1"), "not pinned"),
    "a tag in a flow mapping": (step("{uses: owner/action@v1}"), "not pinned"),
    "a tag in a flow list": (job("    steps: [{uses: owner/action@v1}]\n"), "not pinned"),
    "a block scalar": (step("uses: |\n          owner/action@v1"), "not pinned"),
    "a reusable workflow by branch": (
        "on: push\njobs:\n  a:\n    uses: owner/repo/.github/workflows/b.yml@main\n",
        "not pinned",
    ),
    "an image by tag": (step("uses: docker://alpine:3"), "digest"),
    "a container by tag": (job("    container: node:24\n"), "container"),
    "a container mapping by tag": (job("    container:\n      image: node:24\n"), "container"),
    "a container from an expression": (job("    container: ${{ vars.IMAGE }}\n"), "container"),
    "a service by tag": (job("    services:\n      db:\n        image: postgres:17\n"), "service db"),
    "a local action outside .github": (
        {
            workflow: step("uses: ./tools/x"),
            "tools/x/action.yml": composite("uses: owner/action@main"),
        },
        "not under .github/",
    ),
    "a local action with a loose step": (
        {
            workflow: step("uses: ./.github/tools/x"),
            ".github/tools/x/action.yml": composite("uses: owner/action@main"),
        },
        "not pinned",
    ),
    "a local action that is not there": (step("uses: ./.github/actions/none"), "no file to read"),
    "a folder no checkout made": (
        {
            workflow: step("uses: ./other/.github/actions/x"),
            ".github/actions/x/action.yml": composite(f"uses: {good}"),
        },
        "not under .github/",
    ),
    "the folder of another repository": (
        {
            workflow: checkout(
                "          repository: owner/other\n          path: other\n",
                "./other/.github/actions/x",
            ),
            ".github/actions/x/action.yml": composite(f"uses: {good}"),
        },
        "not under .github/",
    ),
    "a path that climbs out": (step("uses: ./.github/../tools/x"), "not under .github/"),
    "a docker action built from a Dockerfile": (
        {
            workflow: step("uses: ./.github/actions/x"),
            ".github/actions/x/action.yml": "runs:\n  using: docker\n  image: Dockerfile\n",
        },
        "image of the action",
    ),
    "broken YAML": ("on: push\njobs: [\n", "cannot be read"),
    "a key written twice": (step(f"uses: owner/action@v1\n        uses: {good}"), "written twice"),
    "an empty workflow": ("", "neither"),
    "steps that are no list": (job("    steps: none\n"), "not a list"),
}


def run(files, env=None):
    if isinstance(files, str):
        files = {workflow: files}
    with tempfile.TemporaryDirectory() as root:
        for name, text in files.items():
            path = os.path.join(root, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as file:
                file.write(text)
        copy = os.path.join(root, ".github", "pinned-actions.sh")
        shutil.copyfile(script, copy)
        done = subprocess.run(["bash", copy], capture_output=True, text=True, env=env)
        return done.returncode, done.stdout + done.stderr


failures = []
for name, files in passes.items():
    code, output = run(files)
    if code != 0:
        failures.append(f"should pass: {name}\n{output}")
for name, (files, message) in refused.items():
    code, output = run(files)
    if code == 0 or message not in output:
        failures.append(f"should be refused ({message}): {name}\n{output}")

# Without PyYAML the check says so: -S leaves the system packages out.
with tempfile.TemporaryDirectory() as bin:
    with open(os.path.join(bin, "python3"), "w") as file:
        file.write(f'#!/bin/sh\nexec "{sys.executable}" -S "$@"\n')
    os.chmod(os.path.join(bin, "python3"), 0o755)
    env = dict(os.environ, PATH=bin + os.pathsep + os.environ["PATH"])
    code, output = run(step(f"uses: {good}"), env)
    if code == 0 or "PyYAML is missing" not in output:
        failures.append(f"should say that PyYAML is missing\n{output}")

for failure in failures:
    print(failure, file=sys.stderr)
total = len(passes) + len(refused) + 1
print(f"{total - len(failures)} of {total} cases as expected")
sys.exit(1 if failures else 0)
PYTHON
