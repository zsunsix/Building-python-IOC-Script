"""Garante que nenhum segredo real foi commitado nos arquivos de configuração."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_env_example_only_has_placeholders():
    for line in (ROOT / ".env.example").read_text().splitlines():
        key, _, value = line.partition("=")
        if any(k in key for k in ("PASSWORD", "SECRET", "API_KEY")):
            assert value == "" or value.startswith("CHANGE_ME"), line


def test_compose_has_no_literal_passwords_and_pinned_images():
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}" in compose
    for line in compose.splitlines():
        if line.strip().startswith("image:"):
            assert ":latest" not in line and line.count(":") >= 2, line


def test_dotenv_is_gitignored():
    assert ".env" in (ROOT / ".gitignore").read_text().splitlines()
