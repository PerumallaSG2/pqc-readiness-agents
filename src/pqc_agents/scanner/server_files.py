"""TLS and SSH settings in nginx and sshd configuration files."""

from __future__ import annotations

import re

from ..models import Exposure, Finding
from . import findings as build
from .algorithms import is_hybrid_group
from .client_findings import protocol_findings
from .files import Tree, line_of
from .spring_config import Setting

_NGINX_DIRECTIVE = re.compile(r"(?<![^\s;{}])(ssl_protocols|ssl_ecdh_curve)\s+([^;{}]+);")
_KEX = re.compile(r"(?im)^[ \t]*KexAlgorithms[ \t=]+(\S+)")
_PQ_KEX = ("mlkem", "sntrup761")


def find(tree: Tree, notes: list[str]) -> list[Finding]:
    found = []
    for rel in tree.matching(r".*\.conf(\.template)?|sshd_config(\..*)?") + _nginx_sites(tree):
        text = _without_comments(tree.read(rel))
        directives = list(_NGINX_DIRECTIVE.finditer(text))
        for match in directives:
            found += _nginx(tree, rel, line_of(text, match.start(1)), match[1], match[2].split())
        if directives:
            notes.append(
                f"{rel}: nginx TLS settings were checked, but its listen ports are not listed as endpoints."
            )
        if "sshd" in rel:
            found += [
                _ssh(tree, rel, line_of(text, m.start(1)), m[1])
                for m in _KEX.finditer(text)
                if _classical(m[1])
            ]
    return found


def _nginx_sites(tree: Tree) -> list[str]:
    """Debian keeps nginx sites in files without an extension."""
    return [f for f in tree.files if re.search(r"(^|/)sites-(available|enabled)/[^/.]+$", f)]


def _without_comments(text: str) -> str:
    return re.sub(r"(?m)(^|\s)#[^\n]*", lambda m: m[1] + " " * (len(m[0]) - len(m[1])), text)


def _nginx(tree: Tree, rel: str, line: int, name: str, values: list[str]) -> list[Finding]:
    # nginx is normally the public front door, so its settings are rated as public.
    if name == "ssl_protocols":
        setting = Setting(name, " ".join(values), rel, line)
        return protocol_findings(tree, [v.upper() for v in values], setting, (rel, name), Exposure.PUBLIC)
    groups = [group for value in values for group in value.split(":") if group]
    if groups == ["auto"]:  # the library's own defaults
        return []
    rule = "tls-hybrid-groups" if any(map(is_hybrid_group, groups)) else "tls-classical-groups"
    return [
        build.from_rule(
            rule,
            Exposure.PUBLIC,
            [tree.evidence(rel, line)],
            rel,
            name,
            title=rel,
            algorithm=", ".join(groups),
        )
    ]


def _classical(value: str) -> bool:
    if value[0] in "+^":  # adds to the defaults, which stay on
        return False
    if value[0] == "-":  # removes from the defaults
        return any(name in value for name in _PQ_KEX) or value == "-*"
    return not any(name in value for name in _PQ_KEX)


def _ssh(tree: Tree, rel: str, line: int, value: str) -> Finding:
    return build.from_rule(
        "ssh-classical-kex",
        Exposure.PUBLIC,
        [tree.evidence(rel, line)],
        rel,
        value,
        title=rel,
        algorithm=value,
    )
