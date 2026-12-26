"""Finds which Java version each module uses. It decides whether its TLS can do hybrid key exchange at all."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .files import Tree, folder_of, line_of

# JDK 27 is the first release whose TLS negotiates X25519MLKEM768 (JEP 527).
FIRST_HYBRID_JDK = 27

_POM = re.compile(
    r"<(?:java\.version|maven\.compiler\.release|maven\.compiler\.source|release)>\s*(?:1\.)?(\d+)\s*</"
)
_GRADLE = re.compile(
    r"(?:JavaLanguageVersion\.of\(|(?:source|target)Compatibility\s*=?\s*[\"']?(?:JavaVersion\.VERSION_)?)"
    r"(?:1[._])?(\d+)"
)
_IMAGE = re.compile(
    r"(?im)^\s*FROM\s+(?:--\S+\s+)*\S*?"
    r"(?:temurin|openjdk|corretto|liberica[\w-]*|zulu[\w-]*|jdk|jre|sapmachine|semeru[\w-]*)[^\s:]*:(\d+)"
)


@dataclass(frozen=True)
class JavaVersion:
    version: int
    file: str
    line: int
    is_image: bool  # a Docker image says what really runs; a build file only says what it is compiled for

    @property
    def hybrid_tls(self) -> bool:
        return self.version >= FIRST_HYBRID_JDK


def find(tree: Tree) -> list[JavaVersion]:
    sources = [
        (r"pom\.xml", _POM, False),
        (r"build\.gradle(\.kts)?", _GRADLE, False),
        (r"(.*\.)?Dockerfile(\..*)?|Containerfile", _IMAGE, True),
    ]
    found = []
    for names, pattern, is_image in sources:
        for rel in tree.matching(names):
            text = tree.read(rel)
            if rel.endswith(".xml"):
                text = re.sub(r"<!--[\s\S]*?-->", lambda m: re.sub(r"[^\n]", " ", m[0]), text)
            found += [
                JavaVersion(int(m[1]), rel, line_of(text, m.start(1)), is_image)
                for m in pattern.finditer(text)
            ]
    return found


def for_folder(versions: list[JavaVersion], folder: str) -> JavaVersion | None:
    """The version that applies to a folder: the nearest file upwards, and a Docker image before a build file."""
    while True:
        here = [v for v in versions if folder_of(v.file) == folder]
        if here:
            # In a multi-stage Dockerfile the last FROM is the one that runs.
            images = [v for v in here if v.is_image]
            return images[-1] if images else min(here, key=lambda v: v.version)
        if not folder:
            return None
        folder = folder_of(folder)
