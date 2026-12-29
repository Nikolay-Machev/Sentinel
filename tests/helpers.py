from fastapi.testclient import TestClient

TEST_TOKEN = "test-only-" + "x" * 44
TEST_ORIGIN = "https://testserver"


def private_client(app):
    return TestClient(app, base_url=TEST_ORIGIN, headers={"Authorization": "Bearer " + TEST_TOKEN})


def public_client(app, origin=TEST_ORIGIN):
    client = TestClient(app, base_url=origin, headers={"Origin": origin})
    assert client.get("/").status_code == 200
    return client
