import json

from app.config import ROOT

REALM = json.loads((ROOT / "keycloak" / "zt-realm.json").read_text(encoding="utf-8"))
CLIENTS = {client["clientId"]: client for client in REALM["clients"]}


def test_every_client_is_public_and_stamps_the_gateway_audience():
    for client in CLIENTS.values():
        assert client["publicClient"] is True
        mapper = client["protocolMappers"][0]["config"]
        assert mapper["included.custom.audience"] == "zt-gateway"


def test_approver_client_uses_code_flow_with_pkce_and_exact_redirects():
    client = CLIENTS["zt-approver"]
    assert client["standardFlowEnabled"] is True
    assert client["directAccessGrantsEnabled"] is False
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    for uri in client["redirectUris"] + client["webOrigins"]:
        assert "*" not in uri


def test_password_grant_stays_off_the_browser_client():
    assert CLIENTS["zt-cli"]["standardFlowEnabled"] is False
