# Browser test

Makes a search in a real browser against the simulated cluster, reads the results,
and checks the pages with [axe](https://github.com/dequelabs/axe-core) in light and
dark. It needs Node.js, and no Elasticsearch.

    cd tests/browser
    npm ci
    npx playwright install chromium    # once
    npm test

`node test.mjs people` runs only the part with several people signed in.

Set `BROWSER_CHANNEL=chrome` to use an installed Chrome instead.
