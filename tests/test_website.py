"""Check the static homepage independently of the separately deployed web client."""

from html.parser import HTMLParser
import json
from pathlib import Path
from typing import override

SITE = Path(__file__).resolve().parents[1] / "site"


class HomePage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids: set[str] = set()
        self.urls: list[str] = []
        self.metadata: dict[str, str] = {}

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: value for key, value in attrs if value is not None}
        if "id" in values:
            assert values["id"] not in self.ids
            self.ids.add(values["id"])
        for attr in ("src", "href"):
            if attr in values:
                self.urls.append(values[attr])
        if tag == "meta" and "content" in values:
            self.metadata[values.get("property", values.get("name", ""))] = values["content"]


def test_homepage_links_and_assets():
    page = HomePage()
    page.feed((SITE / "index.html").read_text())
    assert "#clients" in page.urls
    assert "./web/" in page.urls
    for url in page.urls:
        if url.startswith("#"):
            assert url[1:] in page.ids
        elif url not in {"./web/", "./manifest.webmanifest"} and not url.startswith("https://"):
            assert url.startswith("./") and (SITE / url).is_file(), url
    assert not (SITE / "web").exists()


def test_homepage_social_card_and_project():
    html = (SITE / "index.html").read_text()
    page = HomePage()
    page.feed(html)
    assert page.metadata["twitter:card"] == "summary_large_image"
    image = page.metadata["og:image"]
    assert image == page.metadata["twitter:image"] == "https://knocker.fariszr.com/knocker-v2.png"
    assert (SITE / "knocker-v2.png").is_file()
    data = json.loads(html.split('<script type="application/ld+json">')[1].split("</script>")[0])
    assert data["url"] == page.metadata["og:url"] == "https://knocker.fariszr.com/"
    assert data["codeRepository"] == "https://github.com/FarisZR/knocker"
