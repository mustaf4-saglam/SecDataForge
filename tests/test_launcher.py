"""Başlatıcı ve terminal menüsü; gerçek panel, tarayıcı veya ağ açılmaz."""

import sys
from types import SimpleNamespace
from unittest.mock import Mock

from typer.testing import CliRunner

from secdataforge import cli


def test_noninteractive_start_only_shows_help(monkeypatch):
    panel = Mock()
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, [])
    assert result.exit_code == 0
    assert "Usage:" in result.output
    assert "gui" in result.output
    panel.assert_not_called()


def test_terminal_menu_does_not_start_gui_automatically(monkeypatch):
    panel = Mock()
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, ["menu"], input="0\n")
    assert result.exit_code == 0, result.output
    assert "Terminal Menüsü" in result.output
    panel.assert_not_called()


def test_menu_gui_is_explicit_and_returns_to_menu(monkeypatch):
    panel = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, ["menu"], input="5\n0\n")
    assert result.exit_code == 0, result.output
    panel.assert_called_once()
    assert result.output.count("Terminal Menüsü") == 2
    command = panel.call_args.args[0]
    assert command[:4] == [sys.executable, "-m", "streamlit", "run"]
    assert command[command.index("--server.address") + 1] == "127.0.0.1"
    assert panel.call_args.kwargs["cwd"] == cli.BASE_DIR


def test_gui_supports_custom_port(monkeypatch):
    panel = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, ["gui", "--port", "8502"])
    assert result.exit_code == 0, result.output
    command = panel.call_args.args[0]
    assert command[command.index("--server.port") + 1] == "8502"


def test_gui_ctrl_c_returns_to_menu(monkeypatch):
    panel = Mock(side_effect=KeyboardInterrupt)
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, ["menu"], input="5\n0\n")
    assert result.exit_code == 0, result.output
    assert "Grafik arayüzü durduruldu" in result.output
    assert result.output.count("Terminal Menüsü") == 2


def test_menu_executes_commands_without_a_shell(monkeypatch):
    panel = Mock()
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, ["menu"], input="3\ncollect --help\n0\n")
    assert result.exit_code == 0, result.output
    assert "--resume" in result.output
    panel.assert_not_called()


def test_menu_handles_bad_input_and_eof():
    result = CliRunner().invoke(cli.app, ["menu"], input="invalid\n3\n'\n3\nmenu\n")
    assert result.exit_code == 0, result.output
    assert "Geçersiz seçim" in result.output
    assert "Zaten terminal menüsündesiniz" in result.output
    assert "Terminal menüsü kapatıldı" in result.output


def test_missing_dashboard_is_reported(monkeypatch, tmp_path):
    panel = Mock()
    monkeypatch.setattr(cli, "BASE_DIR", tmp_path)
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, ["gui"])
    assert result.exit_code == 1
    assert "Panel dosyası bulunamadı" in result.output
    panel.assert_not_called()


def test_failed_gui_does_not_close_menu(monkeypatch):
    panel = Mock(return_value=SimpleNamespace(returncode=1))
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, ["menu"], input="5\n0\n")
    assert result.exit_code == 0, result.output
    assert result.output.count("Terminal Menüsü") == 2


def test_gui_rejects_invalid_port(monkeypatch):
    panel = Mock()
    monkeypatch.setattr(cli.subprocess, "run", panel)
    result = CliRunner().invoke(cli.app, ["gui", "--port", "0"])
    assert result.exit_code != 0
    panel.assert_not_called()
