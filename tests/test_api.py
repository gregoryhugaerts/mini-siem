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
    assert client.get("/events").json()["total"] == 3


def test_search(client, events):
    resp = client.get("/events/search", params={"query": 'data.src_ip = "10.0.0.5"'})
    assert resp.status_code == 200
    assert [e["id"] for e in resp.json()["items"]] == [1]


def test_search_syntax_error_is_400(client):
    resp = client.get("/events/search", params={"query": "id =="})
    assert resp.status_code == 400
    assert "Invalid query" in resp.json()["detail"]


def test_search_bad_value_is_400(client):
    resp = client.get("/events/search", params={"query": "id in 1"})
    assert resp.status_code == 400
    assert "`in` requires a list" in resp.json()["detail"]


def _add_events(client, n, timestamp=lambda i: f"2024-01-{i + 1:02d}T00:00:00"):
    client.post("/sources", json={"name": "s", "type": "t"})
    client.post(
        "/events",
        json=[{"timestamp": timestamp(i), "source": 1, "data": {"n": i}} for i in range(n)],
    )


def test_events_are_paged_newest_first(client):
    _add_events(client, 5)
    page = client.get("/events", params={"limit": 2}).json()
    assert page["total"] == 5
    assert (page["limit"], page["offset"]) == (2, 0)
    assert [e["data"]["n"] for e in page["items"]] == [4, 3]

    page = client.get("/events", params={"limit": 2, "offset": 4}).json()
    assert [e["data"]["n"] for e in page["items"]] == [0]


def test_paging_past_the_end_is_empty(client):
    _add_events(client, 3)
    page = client.get("/events", params={"offset": 10}).json()
    assert page == {"items": [], "total": 3, "limit": 100, "offset": 10}


def test_events_without_timestamp_sort_last(client):
    _add_events(client, 3, timestamp=lambda i: None if i == 2 else f"2024-01-0{i + 1}T00:00:00")
    items = client.get("/events").json()["items"]
    assert [e["data"]["n"] for e in items] == [1, 0, 2]


def test_same_timestamp_pages_without_overlap(client):
    _add_events(client, 7, timestamp=lambda i: "2024-01-01T00:00:00")
    seen = []
    for offset in range(0, 7, 3):
        seen += [e["id"] for e in client.get("/events", params={"limit": 3, "offset": offset}).json()["items"]]
    assert sorted(seen) == list(range(1, 8))


def test_search_is_paged_with_total_of_all_matches(client):
    _add_events(client, 6)
    page = client.get(
        "/events/search", params={"query": "data.n >= 2", "limit": 3, "offset": 1}
    ).json()
    assert page["total"] == 4
    assert [e["data"]["n"] for e in page["items"]] == [4, 3, 2]


def test_limit_bounds_are_enforced(client):
    assert client.get("/events", params={"limit": 0}).status_code == 422
    assert client.get("/events", params={"limit": 1001}).status_code == 422
    assert client.get("/events", params={"offset": -1}).status_code == 422
