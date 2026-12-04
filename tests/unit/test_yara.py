from pathlib import Path

import pytest

from libs.detection.yara_engine import YaraEngine, validate_rule, yara

pytestmark = pytest.mark.skipif(yara is None, reason="yara-python não instalado")
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def engine():
    return YaraEngine(str(ROOT / "rules/yara"))


def test_eicar_uses_severity_meta(engine):
    [m] = engine.scan_bytes(b"xx EICAR-STANDARD-ANTIVIRUS-TEST-FILE xx")
    assert (m.rule, m.score) == ("EICAR_Test_File", 30)


def test_webshell(engine):
    [m] = engine.scan_bytes(b"<?php @eval($_POST['cmd']); ?>")
    assert m.rule == "Webshell_PHP_Eval_Input" and m.score == 70


def test_scan_file_and_clean_file(engine, tmp_path):
    bad = tmp_path / "m.bin"
    bad.write_bytes(b"\x00 gentilkiwi \x00 sekurlsa::logonpasswords")
    assert [m.rule for m in engine.scan_file(str(bad))] == ["HackTool_Mimikatz_Strings"]
    good = tmp_path / "ok.txt"
    good.write_text("nada aqui")
    assert engine.scan_file(str(good)) == []
    assert engine.scan_file(str(tmp_path / "nao-existe")) == []


def test_invalid_rule_is_skipped(tmp_path):
    (tmp_path / "ruim.yar").write_text("rule X { condition: nao_existe }")
    (tmp_path / "boa.yar").write_text('rule Y { strings: $a = "abc" condition: $a }')
    eng = YaraEngine(str(tmp_path))
    assert list(eng.files) == [f"{tmp_path.name}_boa"]
    assert validate_rule("rule X { condition: nao_existe }") is not None
