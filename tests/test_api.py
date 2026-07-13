from detective.api import ROUTES, _static, config_js


def test_config_js_from_env(monkeypatch):
    monkeypatch.setenv("COGNITO_CLIENT_ID", "abc123")
    monkeypatch.setenv("COGNITO_DOMAIN", "https://x.auth.us-east-1.amazoncognito.com")
    js = config_js()
    assert 'clientId: "abc123"' in js
    assert "amazoncognito.com" in js
    assert 'apiUrl: ""' in js


def test_static_routes_serve_bundled_files():
    index = _static("/")
    assert index["statusCode"] == 200
    assert "<title>Cloud Detective</title>" in index["body"]
    app = _static("/app.js")
    assert "exchangeCode" in app["body"]
    assert _static("/nope.js") is None


def test_api_route_table():
    assert set(ROUTES) == {
        "/api/summary", "/api/findings", "/api/costwatch", "/api/inventory"
    }


def test_accounts_post_rejects_bad_arn(monkeypatch):
    import json
    from detective.api import _accounts_post
    monkeypatch.setenv("ACCOUNTS_PARAM", "/cd/accounts")
    resp = _accounts_post({"body": json.dumps({"role_arn": "not-an-arn"})})
    assert resp["statusCode"] == 400
    assert "role_arn" in json.loads(resp["body"])["error"]


def test_accounts_post_validates_assume_before_saving(monkeypatch):
    import json
    from detective import api as api_mod
    monkeypatch.setenv("ACCOUNTS_PARAM", "/cd/accounts")
    monkeypatch.setattr(api_mod, "_load_accounts", lambda: [])
    saved = {}
    monkeypatch.setattr(api_mod, "_save_accounts",
                        lambda entries: saved.update(entries=entries))

    from detective import accounts as accounts_mod

    def deny(arn):
        raise RuntimeError("AccessDenied")

    monkeypatch.setattr(accounts_mod, "assume_session", deny)
    resp = api_mod._accounts_post({"body": json.dumps(
        {"role_arn": "arn:aws:iam::111122223333:role/cloud-detective-readonly"})})
    assert resp["statusCode"] == 400
    assert "could not assume" in json.loads(resp["body"])["error"]
    assert not saved  # nothing persisted on failed validation

    class _FakeSession:
        def client(self, svc):
            class _Sts:
                def get_caller_identity(self):
                    return {"Account": "111122223333"}
            return _Sts()

    monkeypatch.setattr(accounts_mod, "assume_session", lambda arn: _FakeSession())
    resp = api_mod._accounts_post({"body": json.dumps(
        {"role_arn": "arn:aws:iam::111122223333:role/cloud-detective-readonly",
         "label": "second"})})
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["account_id"] == "111122223333"
    assert saved["entries"][0]["label"] == "second"


def test_accounts_post_remove(monkeypatch):
    import json
    from detective import api as api_mod
    monkeypatch.setenv("ACCOUNTS_PARAM", "/cd/accounts")
    monkeypatch.setattr(api_mod, "_load_accounts", lambda: [
        {"account_id": "111122223333", "role_arn": "arn:x", "label": ""}])
    saved = {}
    monkeypatch.setattr(api_mod, "_save_accounts",
                        lambda entries: saved.update(entries=entries))
    resp = api_mod._accounts_post({"body": json.dumps({"remove": "111122223333"})})
    assert resp["statusCode"] == 200
    assert saved["entries"] == []
