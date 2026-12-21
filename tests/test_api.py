import pytest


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
    assert "`in` needs a list" in resp.json()["detail"]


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
    assert page == {"items": [], "total": 3, "limit": 100, "offset": 10, "next_cursor": None}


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


# Event timestamps ----------------------------------------------------------


@pytest.mark.parametrize(
    ("sent", "stored"),
    [
        ("2024-01-01T12:00:00", "2024-01-01T12:00:00"),  # no offset: taken as UTC
        ("2024-01-01T12:00:00Z", "2024-01-01T12:00:00"),
        ("2024-01-01T12:00:00+02:00", "2024-01-01T10:00:00"),
        ("2024-01-01T12:00:00-05:00", "2024-01-01T17:00:00"),
        ("2024-01-01T00:30:00+01:00", "2023-12-31T23:30:00"),  # crosses midnight
        ("2024-01-01T12:00:00.123456+0000", "2024-01-01T12:00:00.123456"),  # Suricata
        ("2024-01-01 12:00:00", "2024-01-01T12:00:00"),
        (1704110400, "2024-01-01T12:00:00"),  # epoch seconds
        ("2024-01-01", "2024-01-01T00:00:00"),
        (None, None),
    ],
)
def test_event_timestamps_are_stored_in_utc(client, sent, stored):
    client.post("/sources", json={"name": "s", "type": "t"})
    resp = client.post("/events", json={"timestamp": sent, "source": 1, "data": {}})
    assert resp.status_code == 201
    assert client.get("/events").json()["items"][0]["timestamp"] == stored


def test_timestamp_can_be_left_out(client):
    client.post("/sources", json={"name": "s", "type": "t"})
    assert client.post("/events", json={"source": 1, "data": {}}).status_code == 201


@pytest.mark.parametrize(
    ("event", "field"),
    [
        ({"timestamp": "not a date", "source": 1, "data": {}}, "timestamp"),
        ({"timestamp": "2024-13-01", "source": 1, "data": {}}, "timestamp"),
        ({"source": "one", "data": {}}, "source"),
        ({"data": {}}, "source"),
        ({"source": 1}, "data"),
        ({"source": 1, "data": "text"}, "data"),
    ],
)
def test_invalid_events_get_a_422_naming_the_field(client, event, field):
    resp = client.post("/events", json=event)
    assert resp.status_code == 422
    assert any(field in error["loc"] for error in resp.json()["detail"])


def test_one_bad_event_rejects_the_whole_batch(client):
    client.post("/sources", json={"name": "s", "type": "t"})
    good = {"timestamp": "2024-01-01T00:00:00Z", "source": 1, "data": {}}
    bad = {"timestamp": "nope", "source": 1, "data": {}}
    resp = client.post("/events", json=[good, bad, good])
    assert resp.status_code == 422
    # The error points at the second event in the list.
    assert any(1 in error["loc"] for error in resp.json()["detail"])
    assert client.get("/events").json()["total"] == 0


def _follow_cursors(client, path, **params):
    """Every page via next_cursor; returns (ids, number of pages)."""
    ids, pages, cursor = [], 0, None
    while True:
        query = dict(params, **({"cursor": cursor} if cursor else {}))
        page = client.get(path, params=query).json()
        ids += [e["id"] for e in page["items"]]
        pages += 1
        cursor = page["next_cursor"]
        if cursor is None:
            return ids, pages


def test_cursor_paging_visits_every_event_once(client):
    # Shared timestamps and events without one: the hard cases for the order.
    _add_events(client, 9, timestamp=lambda i: None if i in (2, 5) else f"2024-01-0{i % 3 + 1}T00:00:00")
    expected = [e["id"] for e in client.get("/events").json()["items"]]
    ids, pages = _follow_cursors(client, "/events", limit=2)
    assert ids == expected
    assert pages == 5


def test_last_page_has_no_cursor(client):
    _add_events(client, 4)
    assert client.get("/events", params={"limit": 4}).json()["next_cursor"] is None
    assert client.get("/events", params={"limit": 3}).json()["next_cursor"] is not None


def test_cursor_is_not_shifted_by_new_events(client):
    _add_events(client, 6)
    first = client.get("/events", params={"limit": 3}).json()
    # New events arrive (newer than everything) between two page reads.
    _add_events(client, 4, timestamp=lambda i: f"2030-01-01T00:00:0{i}")
    by_cursor = client.get("/events", params={"limit": 3, "cursor": first["next_cursor"]}).json()
    by_offset = client.get("/events", params={"limit": 3, "offset": 3}).json()
    assert [e["data"]["n"] for e in by_cursor["items"]] == [2, 1, 0]
    assert [e["data"]["n"] for e in by_offset["items"]] != [2, 1, 0]  # what offsets got wrong


def test_search_follows_cursors(client):
    _add_events(client, 7)
    ids, _ = _follow_cursors(client, "/events/search", query="data.n >= 2", limit=2)
    assert len(ids) == 5 and len(set(ids)) == 5


@pytest.mark.parametrize("cursor", ["nope", "e30", "eyJ0IjogMSwgImkiOiAiMSJ9", "!!!"])
def test_bad_cursor_is_400(client, cursor):
    resp = client.get("/events", params={"cursor": cursor})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid cursor."


def test_cursor_and_offset_together_is_400(client):
    _add_events(client, 3)
    cursor = client.get("/events", params={"limit": 1}).json()["next_cursor"]
    resp = client.get("/events", params={"cursor": cursor, "offset": 1})
    assert resp.status_code == 400
