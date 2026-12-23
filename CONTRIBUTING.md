# Work on lauger

You need [Rust](https://rustup.rs) 1.89 or later and a C compiler, and [Node.js](https://nodejs.org) for the browser test.

```
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
cd tests/browser && npm ci && npm test
```

The tests use a simulated Elasticsearch, so they need no cluster. [lab](lab/README.md) has a real one, with all
four data tiers and single sign-on.

## Rules

- lauger only reads from Elasticsearch.
- It never says "no match" about data that it didn't search, and never calls a partial result complete.
- No real log data, addresses, names or keys in code, tests or pictures.
- Use the words in the [glossary](GLOSSARY.md).

[CLAUDE.md](CLAUDE.md) explains how the parts fit together, and why.

## Pull requests

For a new feature, please open an issue first. Whatever reaches main installs itself on servers, so the owner reads every
pull request from someone else before merging it.

## Pictures

The recordings and drawings in the guides come from [one script](docs/record/README.md). Run it when the page changes.

## What happens on GitHub

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/release-dark.svg">
  <img src="docs/images/release-light.svg" alt="A change to main is tested, published as a numbered release, and installed by servers that update themselves" width="640">
</picture>

Changes to the code are tested in pull requests. Main tests them again, unless exactly the same files
passed in a pull request from a branch of this repository. After that, main is published as a
[release](https://github.com/GlennHD/lauger/releases), and servers that update themselves install it. The same
run writes the [test coverage](https://github.com/GlennHD/lauger/tree/coverage). For changes
to documentation alone, the tests are skipped.
