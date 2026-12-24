"""Public pages, search-engine metadata and what must stay out of search results."""
import re

import pytest

PUBLIC = ["/", "/about", "/privacy", "/terms"]


@pytest.mark.parametrize("path", PUBLIC)
def test_public_page_metadata(client, app, path):
    r = client.get(path)
    html = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "X-Robots-Tag" not in r.headers and 'name="robots"' not in html
    assert f'<link rel="canonical" href="{app.config["SITE_URL"]}{path}">' in html
    for tag in ("og:title", "og:description", "og:url", "og:image"):
        assert f'property="{tag}"' in html
    assert len(re.findall(r"<h1[ >]", html)) == 1
    assert html.count('class="public-nav"') == 1  # no duplicate navigation


def test_titles_and_descriptions_are_unique(client):
    pages = [client.get(p).get_data(as_text=True) for p in PUBLIC]
    titles = {re.search(r"<title>(.*?)</title>", h).group(1) for h in pages}
    descriptions = {re.search(r'name="description" content="(.*?)"', h).group(1) for h in pages}
    assert len(titles) == len(descriptions) == len(PUBLIC)
    assert all(50 <= len(d) <= 160 for d in descriptions)


def test_robots_and_sitemap(client, app):
    robots = client.get("/robots.txt")
    assert robots.mimetype == "text/plain" and b"/sitemap.xml" in robots.data and b"Disallow: /\n" not in robots.data
    sitemap = client.get("/sitemap.xml")
    assert sitemap.mimetype == "application/xml"
    urls = re.findall(r"<loc>(.*?)</loc>", sitemap.get_data(as_text=True))
    assert urls == [app.config["SITE_URL"] + p for p in PUBLIC]


@pytest.mark.parametrize("path", ["/login", "/register", "/dashboard", "/history", "/api/stats", "/admin/", "/missing"])
def test_other_pages_are_not_indexed(client, path):
    assert client.get(path).headers["X-Robots-Tag"] == "noindex, nofollow"


def test_logged_in_pages_use_sidebar_only_and_are_not_cached(auth_client):
    for path in ["/about", "/privacy", "/terms", "/dashboard", "/history", "/investigate"]:
        r = auth_client.get(path)
        assert b'id="sidebar"' in r.data and b"public-nav" not in r.data
        assert r.headers["Cache-Control"] == "no-store"


def test_benchmark_is_never_shown_without_its_caveat(client):
    assert b"do not predict real-world accuracy" in client.get("/").data or b"Benchmark accuracy" not in client.get("/").data
    assert b"Known false positives" in client.get("/about").data


def test_health_does_not_use_the_database(client, app):
    from sqlalchemy import event
    from database.db import db
    queries = []
    with app.app_context():
        event.listen(db.engine, "before_cursor_execute", lambda *a: queries.append(a[2]))
    r = client.get("/health")
    assert r.status_code == 200 and r.get_json()["status"] == "ok" and queries == []
