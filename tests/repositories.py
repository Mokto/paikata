"""Offline whole-tree inventory and advisory controls for frozen teaching examples."""

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections import Counter
from pathlib import Path
from urllib.parse import unquote
from urllib.request import urlopen


snapshots = {
    "express": ("npm", 552, "Azure-Samples/js-e2e-express-server",
                 "4d9352bb22130faa3f0321a80c504e8453386138",
                 "36806647a509d4e2a9dbf26438be3d0f47fc4bd7040bc88a34800da00862ac8d"),
    "flask22": ("pypi", 2, "Azure-Samples/msdocs-python-flask-webapp-quickstart",
                 "223b3cf48eb78f055f670202ead044e98ab0360a",
                 "771e98539610c72e9ced74c375ee529278b5fe95f33b53fbe415457728d1297b"),
    "flask31": ("pypi", 1, "Azure-Samples/msdocs-python-flask-webapp-quickstart",
                 "5bfb67bffda1a5083e33fec45861de6b55f74e57",
                 "9f1525a7c4f5df31914402d5d4b0166bdaece809c5b2ae056285122fa84c45fe"),
    "book24": ("cargo", 103, "rust-cli/book",
                "c3948a1d7b25d627611c5520bf7024038bfbe122",
                "512d4ad8ec54cdae8f361e29e1d20f5768924081f271bd0cb8946e8f01b93392"),
    "book25": ("cargo", 111, "rust-cli/book",
                "c5bebbdde5bba39bd55e87c830a9e1e64f6a7951",
                "86db568d506b9fc9d7d156d2736823b3aa9ccbc884ad245b22fa6b77ca46cc89"),
    "examples": ("golang", 111, "golang/example",
                  "e8420e48cb0ab72c0dc1ac230329e313ed218851",
                  "9313442c2dfe3eabc3dc39c9340f1ced5f3a01559e23f601eed9f136ba509264"),
}

controls = {
    "express": [
        ("package-lock.json", "express", "4.19.2", "GHSA-rv95-896h-c2vc", False),
        ("package-lock.json", "express", "4.19.2", "GHSA-qw6h-vgh9-j6wx", True),
        ("package-lock.json", "braces", "3.0.2", "GHSA-grv7-fg5c-xmjg", True),
        ("package-lock.json", "semver", "6.3.1", "GHSA-c2qf-rxjj-qqgw", False),
        ("package-lock.json", "semver", "7.6.0", "GHSA-c2qf-rxjj-qqgw", False),
    ],
    "flask22": [("requirements.txt", "flask", "2.2.2", "GHSA-m2qf-hxjv-5gpq", True)],
    "flask31": [("requirements.txt", "flask", "3.1.0", "GHSA-m2qf-hxjv-5gpq", False)],
    "book24": [("Cargo.lock", "crossbeam-channel", "0.5.12", "RUSTSEC-2025-0024", True)],
    "book25": [("Cargo.lock", "crossbeam-channel", "0.5.15", "RUSTSEC-2025-0024", False)],
    "examples": [
        (f"ragserver/{project}/go.mod", "golang.org/x/net", version, rule, affected)
        for project, version in (("ragserver", "0.28.0"), ("ragserver-langchaingo", "0.28.0"),
                                 ("ragserver-genkit", "0.27.0"))
        for rule, affected in (("GO-2024-2687", False), ("GO-2025-3503", True))
    ],
}


def declared(repo, ecosystem):
    if ecosystem == "npm":
        entries = json.loads((repo / "package-lock.json").read_bytes())["packages"]
        return {("package-lock.json", path.split("node_modules/")[-1], data["version"])
                for path, data in entries.items() if path}
    if ecosystem == "cargo":
        with (repo / "Cargo.lock").open("rb") as stream:
            return {("Cargo.lock", p["name"], p["version"]) for p in tomllib.load(stream)["package"]
                    if p.get("source", "").startswith("registry+")}
    if ecosystem == "pypi":
        pins = (repo / "requirements.txt").read_text()
        return {("requirements.txt", name.lower(), version)
                for name, version in re.findall(r"^([\w.-]+)==([\d.]+)$", pins, re.M)}
    assert ecosystem == "golang"
    return {(str(path.relative_to(repo)), name, version) for path in repo.rglob("go.mod")
            for name, version in re.findall(r"^(?:require |\t)(\S+) v(\S+)", path.read_text(), re.M)}
