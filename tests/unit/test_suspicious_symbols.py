"""Tests for kursak.linux.suspicious_symbols — symbol categorization."""

from kursak.linux.suspicious_symbols import categorize_symbol, get_suspicious_symbols


class TestCategorizeSymbol:
    def test_known_symbol_system(self):
        sym = categorize_symbol("system")
        assert sym is not None
        assert sym.category == "command_execution"

    def test_known_symbol_ptrace(self):
        sym = categorize_symbol("ptrace")
        assert sym is not None
        assert sym.category == "anti_debugging"

    def test_known_symbol_socket(self):
        sym = categorize_symbol("socket")
        assert sym is not None
        assert sym.category == "network_client"

    def test_known_symbol_bind(self):
        sym = categorize_symbol("bind")
        assert sym is not None
        assert sym.category == "network_server"

    def test_known_symbol_setuid(self):
        sym = categorize_symbol("setuid")
        assert sym is not None
        assert sym.category == "privilege_change"

    def test_known_symbol_dlopen(self):
        sym = categorize_symbol("dlopen")
        assert sym is not None
        assert sym.category == "dynamic_loading"

    def test_known_symbol_mprotect(self):
        sym = categorize_symbol("mprotect")
        assert sym is not None
        assert sym.category == "memory_manipulation"

    def test_unknown_symbol_returns_none(self):
        assert categorize_symbol("printf") is None
        assert categorize_symbol("main") is None
        assert categorize_symbol("strlen") is None

    def test_versioned_symbol_stripped(self):
        """Symbols like 'socket@GLIBC_2.17' should match 'socket'."""
        sym = categorize_symbol("socket@GLIBC_2.17")
        assert sym is not None
        assert sym.symbol == "socket"

    def test_has_mitre_technique(self):
        sym = categorize_symbol("system")
        assert sym.possible_mitre_technique is not None
        assert sym.possible_mitre_technique.startswith("T")

    def test_has_confidence(self):
        sym = categorize_symbol("system")
        assert 0.0 < sym.confidence <= 1.0


class TestGetSuspiciousSymbols:
    def test_returns_sorted_list(self):
        symbols = get_suspicious_symbols()
        assert isinstance(symbols, list)
        assert symbols == sorted(symbols)
        assert len(symbols) > 10

    def test_contains_known_symbols(self):
        symbols = get_suspicious_symbols()
        for expected in ["system", "execve", "socket", "ptrace", "bind"]:
            assert expected in symbols
