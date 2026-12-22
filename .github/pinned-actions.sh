#!/usr/bin/env bash
# Every `uses:` of the workflows names a commit, and every container
# image a digest. A tag or a branch can be moved by whoever owns it, and
# a job would then run code nobody reviewed. An action or workflow of
# this repository (./…) has to live under .github/, where it is read in
# turn. The files are read as YAML, and what cannot be read is refused.
#
#   .github/pinned-actions.sh
#
# Needs python3 with PyYAML, both on GitHub's Ubuntu runners.
# .github/pinned-actions.test.sh holds the cases it has to tell apart.
set -euo pipefail
cd "$(dirname "$0")/.."
# Isolated mode: a yaml.py lying in the repository is not imported.
exec python3 -I - <<'PYTHON'
import os
import re
import sys

try:
    import yaml
except ImportError:
    sys.exit("pinned-actions: PyYAML is missing (Debian and Ubuntu: apt install python3-yaml)")

COMMIT = re.compile(r"[\w.-]+(/[\w.-]+)+@[0-9a-f]{40}", re.ASCII)
DIGEST = re.compile(r"[^@\s$]+@sha256:[0-9a-f]{64}")


class Loader(yaml.SafeLoader):
    pass


# PyYAML keeps the last of two equal keys without a word.
def unique_mapping(loader, node):
    keys = [key.value for key, _ in node.value if isinstance(key, yaml.ScalarNode)]
    if len(keys) != len(set(keys)):
        raise yaml.constructor.ConstructorError(None, None, "a key is written twice", node.start_mark)
    return loader.construct_mapping(node)


Loader.add_constructor("tag:yaml.org,2002:map", unique_mapping)

problems = []
queue = []
count = 0


def refuse(path, what):
    problems.append(f"{path}: {what}")


def mapping(path, value, what):
    if isinstance(value, dict):
        return value
    refuse(path, f"{what} is not a mapping")
    return {}


def image(path, value, what):
    if isinstance(value, dict):
        value = value.get("image")
    if not (isinstance(value, str) and DIGEST.fullmatch(value.removeprefix("docker://"))):
        refuse(path, f"{what} is not an image pinned by its digest: {value!r}")


# A ./ path starts from the workspace: the repository itself, or the
# folder a checkout of this repository was given.
def local(path, value, ours, foreign):
    parts = [part for part in value.split("/") if part not in ("", ".")]
    top = ""
    if len(parts) > 1 and parts[0] != ".github" and parts[0] in ours:
        top = parts.pop(0)
    if not parts or parts[0] != ".github" or ".." in parts or top in foreign:
        refuse(path, f"{value} is not under .github/ of this repository")
        return
    target = "/".join(parts)
    if not os.path.realpath(target).startswith(os.path.realpath(".github") + os.sep):
        refuse(path, f"{value} leads out of .github/")
        return
    if os.path.isdir(target):
        found = [f"{target}/{name}" for name in ("action.yml", "action.yaml")]
        found = [name for name in found if os.path.isfile(name)]
    else:
        found = [target] if os.path.isfile(target) and target.endswith((".yml", ".yaml")) else []
    if not found:
        refuse(path, f"{value} has no file to read")
    queue.extend(found)


def steps(path, holder):
    global count
    listed = holder.get("steps", [])
    if not isinstance(listed, list):
        refuse(path, "steps is not a list")
        return set(), set()
    listed = [mapping(path, step, "a step") for step in listed]
    # Where this repository is checked out, and where something else is.
    ours, foreign = set(), set()
    for step in listed:
        if str(step.get("uses", "")).startswith("actions/checkout@"):
            given = mapping(path, step.get("with", {}), "the with of a checkout")
            folder = str(given.get("path", "")).removeprefix("./").strip("/")
            (foreign if "repository" in given or "ref" in given else ours).add(folder)
    for step in listed:
        if "uses" in step:
            count += 1
            uses(path, step["uses"], ours, foreign)
    return ours, foreign


def uses(path, value, ours=frozenset(), foreign=frozenset()):
    if not isinstance(value, str):
        refuse(path, f"uses is not a string: {value!r}")
    elif value.startswith("./"):
        local(path, value, ours, foreign)
    elif value.startswith("docker://"):
        image(path, value, "uses")
    elif not COMMIT.fullmatch(value):
        refuse(path, f"not pinned to a commit: {value}")


def read(path):
    global count
    try:
        with open(path, encoding="utf-8") as file:
            document = yaml.load(file, Loader)
    except Exception as error:
        refuse(path, "cannot be read as YAML: " + " ".join(str(error).split()))
        return
    if not isinstance(document, dict) or not ("jobs" in document or "runs" in document):
        refuse(path, "neither a workflow nor an action")
        return
    if "jobs" in document:
        for name, job in mapping(path, document["jobs"], "jobs").items():
            job = mapping(path, job, f"job {name}")
            if "uses" in job:
                count += 1
                uses(path, job["uses"])
            steps(path, job)
            if "container" in job:
                image(path, job["container"], f"the container of job {name}")
            if "services" in job:
                for service, value in mapping(path, job["services"], "services").items():
                    image(path, value, f"service {service}")
    if "runs" in document:
        runs = mapping(path, document["runs"], "runs")
        using = str(runs.get("using", ""))
        if using == "composite":
            steps(path, runs)
        elif using == "docker":
            # A Dockerfile names its base images where nothing here reads.
            image(path, runs.get("image"), "the image of the action")
        elif not re.fullmatch(r"node\d+", using):
            refuse(path, f"an action using {using!r} is not one this check reads")


for folder, _, names in os.walk(".github"):
    for name in names:
        workflow = folder == os.path.join(".github", "workflows") and name.endswith((".yml", ".yaml"))
        if workflow or name in ("action.yml", "action.yaml"):
            queue.append(f"{folder}/{name}")
if not queue:
    print("no workflow to read")
    sys.exit(0)

queue.sort()
seen = set()
# The list grows while it is read: each local reference adds its file.
for path in queue:
    if path not in seen:
        seen.add(path)
        read(path)

if problems:
    print("these are refused:", file=sys.stderr)
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    sys.exit(1)
print(f"every action is pinned to a commit ({count} uses)")
PYTHON
