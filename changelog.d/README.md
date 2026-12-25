# Changelog fragments

Pull requests add their changelog entry here instead of editing `CHANGELOG.md`, so concurrent PRs do not conflict on `CHANGELOG.md` in the merge queue.

## Adding an entry in a PR

Create a uniquely named Markdown file in `changelog.d/` (not `README.md`):

- Any unique name works — the PR number (`changelog.d/1070.md`) or the branch name with slashes replaced by hyphens (`changelog.d/feat-maddy-0.9.8.md`) when opening a PR that does not have a number yet. Never push again just to rename the file.
- **Line 1:** the target section in `CHANGELOG.md`, exactly one of:
  - `Before you update`
  - `Added`
  - `Changed`
  - `Fixed`
  - `Security`
- **Remaining lines:** the entry exactly as it should appear in `CHANGELOG.md`.

Example (`changelog.d/feat-maddy-0.9.8.md` or `changelog.d/1070.md`):

```markdown
Changed

- Upgrade the qualified Maddy receiving engine from 0.9.5 to 0.9.8.
```

Never edit `CHANGELOG.md` directly in a PR.

## Cutting a release

Assemble all fragments into `CHANGELOG.md` grouped by section (order inside a section does not matter), then delete the fragments in the release commit:

```sh
for sec in "Before you update" Added Changed Fixed Security; do
  out=$(for f in changelog.d/*.md; do
    case "$f" in changelog.d/README.md) continue ;; esac
    [ -f "$f" ] || continue
    if [ "$(head -n 1 "$f")" = "$sec" ]; then
      tail -n +2 "$f" | sed '/./,$!d'
    fi
  done)
  if [ -n "$out" ]; then
    printf '\n### %s\n\n%s\n' "$sec" "$out"
  fi
done
```

Paste the output into `CHANGELOG.md` under the release heading, verify formatting, and remove the merged fragments:

```sh
find changelog.d -maxdepth 1 -name '*.md' ! -name README.md -exec git rm -- {} +
```
