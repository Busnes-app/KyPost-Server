# Changelog fragments

Pull requests add their changelog entry here instead of editing `CHANGELOG.md`, so concurrent PRs do not conflict on `CHANGELOG.md` in the merge queue.

## Adding an entry in a PR

Create `changelog.d/<PR number>.md` (for example, `changelog.d/1070.md`):

- **Line 1:** the target section in `CHANGELOG.md`, exactly one of:
  - `Before you update`
  - `Added`
  - `Changed`
  - `Fixed`
  - `Security`
- **Remaining lines:** the entry exactly as it should appear in `CHANGELOG.md`.

Example (`changelog.d/1070.md`):

```markdown
Changed

- Upgrade the qualified Maddy receiving engine from 0.9.5 to 0.9.8.
```

Never edit `CHANGELOG.md` directly in a PR.

## Cutting a release

Assemble all fragments into `CHANGELOG.md` grouped by section in numeric PR order, then delete the fragments in the release commit:

```sh
for sec in "Before you update" Added Changed Fixed Security; do
  out=$(for f in $(find changelog.d -maxdepth 1 -name '[0-9]*.md' | sort -t/ -k2,2n); do
    if [ "$(head -n 1 "$f")" = "$sec" ]; then
      tail -n +2 "$f" | sed '/./,$!d'
    fi
  done)
  if [ -n "$out" ]; then
    printf '\n### %s\n\n%s\n' "$sec" "$out"
  fi
done
```

Paste the output into `CHANGELOG.md` under the release heading, verify formatting, and remove the merged fragments with `git rm changelog.d/[0-9]*.md`.
