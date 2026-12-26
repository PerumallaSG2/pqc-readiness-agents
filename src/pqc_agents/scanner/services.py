"""Finds the Spring Boot services in the target, with everything known about each of them."""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import runtime, spring_config
from .files import Tree, folder_of, line_of, strip_java_comments
from .runtime import JavaVersion
from .spring_config import SpringConfig

_APP = re.compile(r"@SpringBootApplication\b")
_WEB_STARTER = re.compile(r"spring-boot-starter-(web|webflux|webmvc|jersey)\b")


@dataclass
class Service:
    folder: str  # module folder, "" for the root
    name: str
    config: SpringConfig
    java_files: list[str]
    java: JavaVersion | None
    is_web: bool
    has_actuator: bool
    main: tuple[str, int] | None = None  # file and line of the application class


def find(tree: Tree, java_versions: list[JavaVersion], notes: list[str]) -> list[Service]:
    build_files = tree.matching(r"pom\.xml|build\.gradle(\.kts)?")
    config_files = [f for f in tree.matching(spring_config.BASE_FILE) if "src/" in f or f.count("/") <= 1]
    java_files = [f for f in tree.files if f.endswith(".java")]

    folders = {_module_folder(f, build_files) for f in java_files + config_files}
    services = []
    for folder in sorted(folders):
        own_java = [f for f in java_files if _module_folder(f, build_files) == folder]
        own_config = [f for f in config_files if _module_folder(f, build_files) == folder]
        main = _application_class(tree, own_java)
        if not main and not own_config:
            continue  # a library or a test module
        config = spring_config.load(tree, own_config, notes)
        build_text = "".join(tree.read(f) for f in build_files if folder_of(f) == folder)
        name = config.value("spring.application.name")
        services.append(
            Service(
                folder=folder,
                name=name or folder.rsplit("/", 1)[-1] or tree.root.name,
                config=config,
                java_files=own_java,
                java=runtime.for_folder(java_versions, folder),
                is_web=bool(_WEB_STARTER.search(build_text)),
                has_actuator="spring-boot-starter-actuator" in build_text,
                main=main,
            )
        )
    for rel in tree.matching(spring_config.PROFILE_FILE):
        notes.append(f"{rel}: profile settings were not applied; only the default profile was checked.")
    return services


def _module_folder(rel: str, build_files: list[str]) -> str:
    """The nearest folder upwards with a build file, or the folder that holds src/."""
    build_folders = {folder_of(f) for f in build_files}
    folder = folder_of(rel)
    while folder:
        if folder in build_folders:
            return folder
        folder = folder_of(folder)
    if "" in build_folders:
        return ""
    before_src = re.match(r"(?:(.*?)/)?src/", rel)
    return (before_src[1] or "") if before_src else folder_of(rel)


def _application_class(tree: Tree, java_files: list[str]) -> tuple[str, int] | None:
    for rel in java_files:
        if match := _APP.search(strip_java_comments(tree.read(rel))):
            return rel, line_of(tree.read(rel), match.start())
    return None
