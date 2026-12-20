def test_create_and_get_source(client):
    resp = client.post("/sources", json={"name": "suricata", "type": "ids"})
    assert resp.status_code == 201
    source = resp.json()
    assert source["id"] is not None
    assert client.get(f"/sources/{source['id']}").json() == source
    assert client.get("/sources").json() == [source]


def test_partial_update_source(client):
    source = client.post(
        "/sources", json={"name": "a", "type": "ids", "description": "keep me"}
    ).json()
    resp = client.patch(f"/sources/{source['id']}", json={"name": "b"})
    assert resp.status_code == 200
    assert resp.json() == {**source, "name": "b"}


def test_update_missing_source_is_404(client):
    assert client.patch("/sources/999", json={"name": "x"}).status_code == 404


def test_add_single_and_bulk_events(client):
    client.post("/sources", json={"name": "s", "type": "t"})
    one = {"timestamp": "2024-01-01T00:00:00", "source": 1, "data": {"a": 1}}
    assert client.post("/events", json=one).json() == {"created": 1}
    assert client.post("/events", json=[one, one]).json() == {"created": 2}
    assert len(client.get("/events").json()) == 3


def test_search(client, events):
    resp = client.get("/events/search", params={"query": 'data.src_ip = "10.0.0.5"'})
    assert resp.status_code == 200
    assert [e["id"] for e in resp.json()] == [1]


def test_search_syntax_error_is_400(client):
    resp = client.get("/events/search", params={"query": "id =="})
    assert resp.status_code == 400
    assert "Invalid query" in resp.json()["detail"]


def test_search_bad_value_is_400(client):
    resp = client.get("/events/search", params={"query": "id in 1"})
    assert resp.status_code == 400
    assert "`in` requires a list" in resp.json()["detail"]
