# Demo marketplace

A small marketplace with one deliberately unsafe plugin. CI scans it to show what a skillguard
report looks like. Nothing in this folder is ever run, and nothing here should be: the hosts
are placeholders (`.example`) and the scripts stop on their first line.

Scan it yourself from the repository root:

```powershell
./src/Invoke-SkillGuard.ps1 -Path demo -Config skillguard.json -Suppressions skillguard-suppressions.json
```

The demo keeps to patterns that antivirus products do not match by signature. The harsher
cases (encoded commands, switching off protections, reverse shells) are covered by the
fixtures under `tests/fixtures/`, where such words are stored in defanged form.
