# Knocker website

The public homepage at [knocker.fariszr.com](https://knocker.fariszr.com/) lives in [site/](../site/). Its HTML, CSS, JavaScript and assets can be served as static files. It does not initialize the client or call a Knocker API. **Install Knocker** links to the Android, Web, CLI and GNOME choices.

The [Knocker Web repository](https://github.com/FarisZR/knocker-web) owns the PWA and the publishing workflow. Cloudflare Pages serves the combined site at `knocker.fariszr.com`. Its [Pages build](https://github.com/FarisZR/knocker-web/blob/main/scripts/build-pages.sh) copies this directory to the site root and puts the compiled browser client under `web/`. Keep internal URLs relative so the same files work below a PR preview path. The page and the client share an origin. Only use trusted scripts.

## Search and guides

Each guide in [site/guides/](../site/guides/) is static HTML with a trailing-slash canonical URL. Link new guides from the homepage, give them a distinct title and description, and include each URL once in [sitemap.xml](../site/sitemap.xml). Use relative links for navigation. Keep the web client, previews, fragments and error pages out of the sitemap. The homepage identifies the website, application and source code in JSON-LD. Each guide references the same website and application identifiers.

Cloudflare Pages uses the top-level [404.html](../site/404.html) to return HTTP 404 for unknown paths. Its links start at the domain root so they work at any depth. The [headers file](../site/_headers) sets `X-Robots-Tag: noindex` on PR previews and the alternate Pages hostname. Allow crawlers to fetch those URLs so they can see the header.

Bing Webmaster Tools verifies the domain at [BingSiteAuth.xml](https://knocker.fariszr.com/BingSiteAuth.xml). Keep [the verification file](../site/BingSiteAuth.xml) at the site root with its original filename and contents.

Run `uv run pytest tests/test_website.py` to check links, assets, metadata and the sitemap. After publication, check each sitemap URL for HTTP 200 on the custom domain, a missing path for HTTP 404 and a preview for the noindex header.

## Preview a change

Edit the homepage in this repository. For a quick content check run `python -m http.server --bind 127.0.0.1 --directory site`. For the complete site, check out both projects side by side and run the following from the Knocker Web checkout with Node, pnpm, Bash and jq installed.

```sh
pnpm install --frozen-lockfile
bash scripts/build-pages.sh ../knocker/site
pnpm preview
```

Check the client chooser, the Web link, and direct navigation to `/web/`. The root manifest is generated during assembly. Previously installed windows that open the bare homepage are forwarded to the client. A normal browser always opens the requested page.

The social card is [knocker-v2.png](../site/knocker-v2.png). Its [source](../assets/share.html) uses the same [doorway](../site/door.svg), wordmark and font as the homepage. Export the artboard at 1200 × 630 CSS pixels with the font loaded.

## Publish

Merge homepage changes into this repository's `main` branch. Knocker Web checks for changes every six hours and also rebuilds on pushes to its own `main`. To publish sooner, run [Publish website](https://github.com/FarisZR/knocker-web/actions/workflows/deploy.yml) on Knocker Web's `main` branch.

Cloudflare Pages project `knocker` follows the `cloudflare-pages` branch of `FarisZR/knocker-web`. The branch contains the static site and its PR previews. The Pages build exports the committed files with `mkdir -p out && git archive HEAD | tar -x -C out` and publishes `out/`. The custom domain points to `knocker-49a.pages.dev`. Rocket Loader is disabled for this hostname to preserve the app's script loading order.

For coordinated changes, use the same branch name in both repositories. The Knocker Web PR preview picks up the matching Knocker branch if it exists. Otherwise it reads Knocker's `main`. Re-run the preview after editing the homepage. Merge the homepage before the client when changing the contract between them.
