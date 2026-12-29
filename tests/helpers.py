from fastapi.testclient import TestClient

TEST_TOKEN = "test-only-" + "x" * 44
TEST_ORIGIN = "https://testserver"


def private_client(app):
    return TestClient(app, base_url=TEST_ORIGIN, headers={"Authorization": "Bearer " + TEST_TOKEN})
