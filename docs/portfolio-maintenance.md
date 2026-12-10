# Portfolio maintenance

The site remains static and deployable using its existing GitHub Pages configuration. Editorial content is available without client-side rendering.

- Edit `data/publications.json` for article title, canonical publisher URL, date, English description, tags and category. Featured articles are selected automatically from recent publications while preserving AI coverage. Categories: foundations, acquisition, validation, authenticity.
- Edit `data/navigation.json` for shared navigation and `data/site-pages.json` for sitemap URLs and truthful last-modified dates. Update page dates when content changes; article additions advance affected editorial dates automatically.
- Run `node scripts/render-portfolio.mjs`, then `node scripts/check-portfolio.mjs`. Commit generated files together with data. Do not edit generated blocks manually. The workflow fails if output is stale.
- The existing `python scripts/sync_publications.py --discover --write --check` entry point now delegates rendering to Node. Discovery retains the publisher's Italian description with its language marked; an editor should replace it with an original English technical abstract when available.
- Keep research claims aligned with the public thesis artifact and respect anonymous review boundaries. Original articles remain on the publisher's website.
- Browser, external-link, Lighthouse, WCAG and Search Console checks remain separate from structural CI.

The scheduled publication workflow stages every generated editorial page, RSS and sitemap and validates them before committing. Browser QA covers the new research and bilingual editorial pages plus the policy pages on mobile and desktop. Lighthouse reports are local lab results, not field Core Web Vitals.
