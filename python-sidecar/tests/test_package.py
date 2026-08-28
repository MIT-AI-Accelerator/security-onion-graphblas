import betteronion


def test_package_exposes_version():
    assert isinstance(betteronion.__version__, str)
    assert betteronion.__version__.count(".") == 2
