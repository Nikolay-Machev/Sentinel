from fastapi.testclient import TestClient

TEST_TOKEN = "test-only-" + "x" * 44
TEST_ORIGIN = "https://testserver"


def private_client(app):
    return TestClient(app, base_url=TEST_ORIGIN, headers={"Authorization": "Bearer " + TEST_TOKEN})


def public_client(app, origin=TEST_ORIGIN):
    client = TestClient(app, base_url=origin, headers={"Origin": origin})
    assert client.get("/").status_code == 200
    return client


def approve_profile(client, profile):
    """Explicitly approve a test profile before exercising enforced operations."""
    from sentinel.profiles import PolicyProfile
    active = client.get("/policy/active").json()
    profile = PolicyProfile.model_validate(profile).model_dump(mode="json")
    if active["profile"] == profile:
        return active
    binding = {key: active[key] for key in ("state_id", "revision")}
    response = client.post("/policy/change-preview", json=binding | {"proposed": profile})
    assert response.status_code == 200, response.text
    review = response.json()
    assert review["ready"], review["blockers"]
    receipt = client.post("/policy/approve", json=binding | {
        "review_id": review["review_id"], "confirm": True,
        "acknowledgements": review["required_acknowledgements"],
    })
    assert receipt.status_code == 200, receipt.text
    return receipt.json()
