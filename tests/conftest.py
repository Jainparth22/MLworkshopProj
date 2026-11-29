import pytest

from linkcheck import popular


@pytest.fixture(autouse=True)
def without_installed_popularity_list(tmp_path_factory, monkeypatch):
    """Tests must not depend on whether the list happens to be downloaded."""
    monkeypatch.setenv("LINKCHECK_POPULAR", str(tmp_path_factory.getbasetemp() / "absent.txt"))
    popular.ranks.cache_clear()
    yield
    popular.ranks.cache_clear()
