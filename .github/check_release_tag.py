"""Refuse a release whose tag is not the version the application declares."""

import re
import sys
import tomllib
from pathlib import Path

from packaging.version import Version

from cvewatcher import __version__

tag = sys.argv[1]
if not re.fullmatch(r"v\d+\.\d+\.\d+(-rc\.\d+)?", tag):
    sys.exit(f"{tag}: expected a tag such as v3.0.0 or v3.0.0-rc.1")
project = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
for where, version in (("cvewatcher", __version__), ("pyproject.toml", project)):
    if Version(tag) != Version(version):
        sys.exit(f"{tag} does not match version {version} of {where}")
print(f"{tag} releases version {__version__}")
