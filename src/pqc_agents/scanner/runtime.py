"""Finds which Java version each module uses. It decides whether its TLS can do hybrid key exchange at all."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .files import Tree, folder_of, line_of

# JDK 27 was the first release whose TLS negotiates X25519MLKEM768 by default (JEP 527, JDK-8314323). The long-term
# release 25 got the same change with update 25.0.5 (October 2026). Nothing is known of an update for other releases.
FIRST_HYBRID_JDK = 27
BACKPORT_JDK, BACKPORT_UPDATE = 25, (0, 5)

_VERSION = r"(?:1[._])?(\d+)(?:\.(\d+)\.(\d+))?"  # 21, 1.8, 25.0.5
_POM = re.compile(
    rf"<(?:java\.version|maven\.compiler\.release|maven\.compiler\.source|release)>\s*{_VERSION}\s*</"
)
_GRADLE = re.compile(
    r"(?:JavaLanguageVersion\.of\(|(?:source|target)Compatibility\s*=?\s*[\"']?(?:JavaVersion\.VERSION_)?)"
    + _VERSION
)
_IMAGE = re.compile(
    r"(?im)^\s*FROM\s+(?:--\S+\s+)*\S*?"
    r"(?:temurin|openjdk|corretto|liberica[\w-]*|zulu[\w-]*|jdk|jre|sapmachine|semeru[\w-]*)[^\s:]*:"
    + _VERSION
)


@dataclass(frozen=True)
class JavaVersion:
    version: int
    file: str
    line: int
    is_image: bool  # a Docker image says what really runs; a build file only says what it is compiled for
    update: tuple[int, int] | None = None  # (0, 5) for 25.0.5, None when the file doesn't say

    @property
    def hybrid_tls(self) -> bool | None:
        """None when it depends on an update number that the file doesn't show."""
        if self.version == BACKPORT_JDK:
            return None if self.update is None else self.update >= BACKPORT_UPDATE
        return self.version >= FIRST_HYBRID_JDK

    def __str__(self) -> str:
        return ".".join(map(str, (self.version, *(self.update or ()))))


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
            for match in pattern.finditer(text):
                update = (int(match[2]), int(match[3])) if match[2] else None
                found.append(JavaVersion(int(match[1]), rel, line_of(text, match.start(1)), is_image, update))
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
