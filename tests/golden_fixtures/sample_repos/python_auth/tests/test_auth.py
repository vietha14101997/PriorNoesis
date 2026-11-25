from auth import AuthService


def test_authenticate_valid():
    svc = AuthService()
    assert svc.authenticate("ok_123") is True
