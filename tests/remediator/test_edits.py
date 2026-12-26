"""The text edits on their own: what they change, and when they refuse."""

import pytest
import yaml

from pqc_agents.remediator import compose_edits, nginx_edits, spring_edits, textedit

LOOPBACK = "${SERVER_ADDRESS:127.0.0.1}"


def changed(text, edit):
    assert edit is not None
    assert text.count(edit.before) == 1
    return text.replace(edit.before, edit.after)


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("server.port=8081\n", f"server.port=8081\nserver.address={LOOPBACK}\n"),
        ("server.port = 8081", f"server.port = 8081\nserver.address={LOOPBACK}"),
        ("a=1\r\nserver.port=1\r\nb=2\r\n", f"a=1\r\nserver.port=1\r\nserver.address={LOOPBACK}\r\nb=2\r\n"),
        ("server.port=1\nserver.address=0.0.0.0\n", f"server.port=1\nserver.address={LOOPBACK}\n"),
        ("spring.application.name=x\n", f"server.address={LOOPBACK}\nspring.application.name=x\n"),
        # "server.port=80" also appears inside two other lines, so the edit needs more context.
        (
            "management.server.port=80\nserver.port=80\nx=server.port=80\n",
            f"management.server.port=80\nserver.port=80\nserver.address={LOOPBACK}\nx=server.port=80\n",
        ),
    ],
)
def test_properties(before, after):
    assert changed(before, spring_edits.loopback(before, "application.properties")) == after


@pytest.mark.parametrize(
    "text",
    [
        "server.address=0.0.0.0\nserver.port=1\nserver.address=0.0.0.0\n",  # the last one wins
        "server.port=1\n#---\nspring.config.activate.on-profile=prod\nserver.address=0.0.0.0\n",
        "a=1\n#---\nserver.port=1\n",
        "server.port=\\\n8081\n",
        "",
    ],
)
def test_properties_that_are_left_to_a_person(text):
    assert spring_edits.loopback(text, "application.properties") is None


def test_management_port_gets_its_own_address():
    text = "server.port=1\nmanagement.server.port=2\n"
    after = changed(text, spring_edits.loopback(text, "application.properties", management=True))
    assert after.endswith(
        "management.server.port=2\nmanagement.server.address=${MANAGEMENT_SERVER_ADDRESS:127.0.0.1}\n"
    )


@pytest.mark.parametrize(
    "text",
    [
        "server:\n  port: 8081  # public\n  servlet:\n    context-path: /x\nspring: {}\n",
        "server.port: 8081\nspring:\n  a: 1\n",
        "server:\n  port: 8081\n  address: 0.0.0.0\n",
        "server:\r\n    port: 8081\r\n",
        "spring:\n  application:\n    name: x\n",
        "management:\n  server:\n    port: 9\nserver:\n  port: 9\n",
    ],
)
def test_yaml(text):
    after = yaml.safe_load(changed(text, spring_edits.loopback(text, "application.yml")))
    before = yaml.safe_load(text)
    address = after.pop("server.address", None) or after["server"].pop("address")
    before.get("server", {}).pop("address", None)
    if not after.get("server", True):
        after.pop("server")
    assert address == LOOPBACK
    assert after == before


@pytest.mark.parametrize(
    "text",
    [
        "server: {port: 8081}\n",  # one-line form
        "server:\n  servlet:\n    context-path: /x\n",  # no port line to go next to
        "server:\n  port: 1\n---\nserver:\n  address: 10.0.0.1\n",  # a second document decides
        "a: b: c\n",
        "",
    ],
)
def test_yaml_that_is_left_to_a_person(text):
    assert spring_edits.loopback(text, "application.yml") is None


def compose(port_lines):
    return f"services:\n  web:\n    image: x\n    ports:\n{port_lines}\n  other:\n    image: y\n"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('      - "8080:80"', '      - "127.0.0.1:8080:80"'),
        ("      - 8080:80 # web", "      - 127.0.0.1:8080:80 # web"),
        ("      - '${PORT:-8080}:80/tcp'", "      - '127.0.0.1:${PORT:-8080}:80/tcp'"),
        ('      - "0.0.0.0:8080:80"', '      - "127.0.0.1:8080:80"'),
        (
            "      - target: 80\n        published: 8080",
            "      - target: 80\n        published: 8080\n        host_ip: 127.0.0.1",
        ),
    ],
)
def test_compose(line, expected):
    text = compose(line)
    (port,) = compose_edits.published_ports(text)
    assert port.published == 8080 and port.target == 80
    assert changed(text, compose_edits.loopback(text, port)) == compose(expected)


def test_compose_same_port_in_two_services_edits_the_right_one():
    text = 'services:\n  a:\n    ports:\n      - "80:80"\n  b:\n    ports:\n      - "80:80"\n'
    second = compose_edits.published_ports(text)[1]
    after = yaml.safe_load(changed(text, compose_edits.loopback(text, second)))
    assert after["services"]["a"]["ports"] == ["80:80"]
    assert after["services"]["b"]["ports"] == ["127.0.0.1:80:80"]


@pytest.mark.parametrize("line", ['"3000-3005:3000-3005"', '"80"', '"53:53/udp"', '"${PORT}:80"'])
def test_compose_ports_that_are_not_understood_are_left_out(line):
    assert compose_edits.published_ports(compose(f"      - {line}")) == []


def test_compose_keeps_an_address_someone_chose():
    text = compose('      - "10.0.0.5:8080:80"')
    (port,) = compose_edits.published_ports(text)
    assert compose_edits.loopback(text, port) is None


def test_nginx():
    text = "server {\n  ssl_ecdh_curve X25519:prime256v1; # old\n}\n"
    after = changed(text, nginx_edits.add_hybrid_group(text, 2))
    assert "  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; # old\n" in after
    assert nginx_edits.add_hybrid_group(after, 2) is None
    assert nginx_edits.add_hybrid_group("ssl_ecdh_curve auto;", 1) is None
    assert nginx_edits.add_hybrid_group(text, 99) is None


def test_files_outside_the_project_are_not_read(tmp_path):
    (tmp_path / "secret").write_text("x")
    root = tmp_path / "project"
    root.mkdir()
    (root / "link").symlink_to(tmp_path / "secret")
    assert textedit.read_text(root, "../secret") is None
    assert textedit.read_text(root, "link") is None
