# Pictures for the documentation

`record.mjs` makes every picture in `docs/images`, in light and dark. It runs the real program against a
simulated cluster with made-up logs (`src/demo.rs`), and types and clicks like a person.

You need `ffmpeg`, and Playwright from the browser test:

```
cd tests/browser && npm ci && npx playwright install chromium && cd ../..
node docs/record/record.mjs
```

It takes about 3 minutes. To make only some of them, name them: `drawings` or the name of a picture,
such as `terminal`, `api`, `search`, `search-phone`, `searches`, `results` or `audit`. It needs `curl` and `jq` for `api`.

- **Recordings** (`.webp`) are screenshots of each step, so they stay sharp. Each has a `-still` version for people
  who asked their computer for less motion.
- **Drawings** (`.svg`, in `drawings.mjs`) move with CSS, because GitHub doesn't run scripts.
- **Light, dark and phone** versions are chosen by `<picture>` in the text.

The recordings are 10 MB together, and Git keeps every version. So make them again only when the pages in them have changed.
