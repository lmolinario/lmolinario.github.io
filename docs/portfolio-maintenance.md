# Portfolio maintenance

The site remains static and deployable using its existing GitHub Pages configuration. Editorial content is available without client-side rendering.

- Edit `data/publications.json` for article title, canonical publisher URL, date, English description, tags, category and featured selection. Categories: foundations, acquisition, validation, authenticity.
- Edit `data/navigation.json` for shared navigation and `data/site-pages.json` for sitemap URLs and truthful last-modified dates. Update page dates when content changes; article additions advance affected editorial dates automatically.
- Run `node scripts/render-portfolio.mjs`, then `node scripts/check-portfolio.mjs`. Commit generated files together with data. Do not edit generated blocks manually. The workflow fails if output is stale.
- Keep research claims aligned with the public thesis artifact and respect anonymous review boundaries. Original articles remain on the publisher's website.
- Browser, external-link, Lighthouse, WCAG and Search Console checks remain separate from structural CI.
