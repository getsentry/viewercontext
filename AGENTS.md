# Agent notes

- Don't edit `CHANGELOG.md` or version numbers in PRs. Craft writes the changelog at release time
  (`changelog.policy: auto` in `.craft.yml`), and `scripts/bump-version.sh` sets versions.
- `fixtures/deployed.json` is what deployed services send. Don't edit or delete a case to make a
  change pass; its `rule` says when a case can go. Add a case once services deploy something new.
