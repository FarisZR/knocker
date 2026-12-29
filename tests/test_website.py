"""Check the static website independently of the separately deployed web client."""

from html.parser import HTMLParser
import json
from pathlib import Path
from typing import override
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree

SITE = Path(__file__).resolve().parents[1] / "site"
ROOT = "https://knocker.fariszr.com/"
PAGES = {
    ROOT + path.parent.relative_to(SITE).as_posix() + "/": path
    for path in (SITE / "guides").glob("*/index.html")
}
PAGES[ROOT] = SITE / "index.html"


class Page(HTMLParser):
    def __init__(self, path: Path):
        super().__init__()
        self.ids: set[str] = set()
        self.urls: list[str] = []
        self.metadata: dict[str, str] = {}
        self.canonicals: list[str] = []
        self.html = path.read_text()
        self.feed(self.html)
        self.close()

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: value for key, value in attrs if value is not None}
        if "id" in values:
            assert values["id"] not in self.ids
            self.ids.add(values["id"])
        for attr in ("src", "href"):
            if attr in values:
                self.urls.append(values[attr])
        if tag == "link" and values.get("rel") == "canonical":
            self.canonicals.append(values["href"])
        if tag == "meta" and "content" in values:
            self.metadata[values.get("property", values.get("name", ""))] = values["content"]
        if tag == "img":
            assert values["width"] and values["height"]

    def structured_data(self):
        return json.loads(
            self.html.split('<script type="application/ld+json">')[1].split("</script>")[0]
        )


def test_links_and_assets():
    pages = {url: Page(path) for url, path in PAGES.items()}
    assert "#clients" in pages[ROOT].urls
    assert "./web/" in pages[ROOT].urls
    assert not (SITE / "web").exists()
    homepage_links = {urljoin(ROOT, link) for link in pages[ROOT].urls}
    assert set(pages) - {ROOT} <= homepage_links

    for url, page in pages.items():
        for link in page.urls:
            if link.startswith("https://"):
                continue
            # Content and assets must work under a preview subdirectory too.
            assert not link.startswith("/"), link
            target = urlsplit(urljoin(url, link))
            if target.path in {"/web/", "/manifest.webmanifest"}:
                continue  # Assembled by Knocker Web
            path = target.path.lstrip("/")
            if target.path.endswith("/"):
                assert ROOT + path in pages, (url, link)
                if target.fragment:
                    assert target.fragment in pages[ROOT + path].ids, (url, link)
            else:
                assert (SITE / path).is_file(), (url, link)


def test_sitemap_and_canonical_pages():
    sitemap = ElementTree.parse(SITE / "sitemap.xml")
    urls = [loc.text for loc in sitemap.findall("{*}url/{*}loc")]
    assert len(urls) == len(set(urls)) == len(PAGES) > 1
    assert set(urls) == set(PAGES)
    assert f"Sitemap: {ROOT}sitemap.xml" in (SITE / "robots.txt").read_text()
    titles, descriptions = set(), set()
    for url, path in PAGES.items():
        page = Page(path)
        assert page.canonicals == [url]
        assert page.metadata["og:url"] == url
        assert "noindex" not in page.metadata.get("robots", "")
        assert page.metadata["twitter:card"] == "summary_large_image"
        assert page.metadata["og:image"] == ROOT + "knocker-v2.png"
        assert page.html.count("<h1>") == 1
        titles.add(page.html.split("<title>")[1].split("</title>")[0].strip())
        descriptions.add(page.metadata["description"].strip())
    assert "" not in titles | descriptions
    assert len(titles) == len(descriptions) == len(PAGES)


def test_project_and_guide_metadata():
    home = Page(PAGES[ROOT])
    assert home.metadata["og:image"] == home.metadata["twitter:image"]
    assert (SITE / "knocker-v2.png").is_file()
    graph = {node["@type"]: node for node in home.structured_data()["@graph"]}
    website, software, source = (
        graph["WebSite"],
        graph["SoftwareApplication"],
        graph["SoftwareSourceCode"],
    )
    assert website["url"] == software["url"] == source["url"] == ROOT
    assert website["about"]["@id"] == source["targetProduct"]["@id"] == software["@id"]
    assert source["codeRepository"] == "https://github.com/FarisZR/knocker"
    for url, path in PAGES.items():
        if url != ROOT:
            data = Page(path).structured_data()
            assert data["url"] == url
            assert data["isPartOf"]["@id"] == website["@id"]
            assert data["about"]["@id"] == software["@id"]


def test_error_page_and_preview_indexing():
    error = Page(SITE / "404.html")
    assert error.metadata["robots"] == "noindex"
    assert "/" in error.urls and "/web/" in error.urls
    headers = (SITE / "_headers").read_text().strip().split("\n\n")
    assert "/pr-preview/*\n  X-Robots-Tag: noindex" in headers
    assert "https://knocker-49a.pages.dev/*\n  X-Robots-Tag: noindex" in headers
