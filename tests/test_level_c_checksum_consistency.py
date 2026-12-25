# SPDX-License-Identifier: Apache-2.0
"""Level-C package consistency: scorecard_latest.json, the README Evidence Manifest section,
evidence/MANIFEST.md, and the newest Release Provenance row state the same byte size and SHA-256."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCORECARD = ROOT / "scorecard_latest.json"
README = ROOT / "README.md"
MANIFEST = ROOT / "evidence" / "MANIFEST.md"

STALE_SIZE_TOKENS = ("45812", "45,812")
STALE_SHA_PREFIX = "e427b374"
HEX = r"[0-9a-f]"


def _section(text: str, heading: str) -> str:
    """Return the body of the markdown section that starts with `heading` (up to the next '## ')."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == heading]
    assert len(starts) == 1, f"expected exactly one {heading!r} heading, found {len(starts)}"
    start = starts[0] + 1
    end = len(lines)
    for i in range(start, len(lines)):
        if lines[i].startswith("## "):
            end = i
            break
    body = "\n".join(lines[start:end])
    assert body.strip(), f"section {heading!r} is empty"
    return body


def _package_line(section: str, where: str) -> tuple[int, str]:
    matches = re.findall(
        r"^- Level-C package: (\S+) \(([0-9][0-9,]*) bytes, SHA-256 `(" + HEX + r"{64})`\)\s*$",
        section,
        flags=re.M,
    )
    assert len(matches) == 1, f"{where}: expected exactly one current Level-C package line, found {len(matches)}"
    url, size, sha = matches[0]
    assert url == "https://idemcore.net/downloads/idemcore-flight-recorder-level-c.tar.gz", (where, url)
    return int(size.replace(",", "")), sha


def _scorecard_level_c() -> tuple[int, str]:
    data = json.loads(SCORECARD.read_text(encoding="utf-8"))
    synced = data["synced_from"]
    size = synced["level_c_bundle_bytes"]
    sha = synced["level_c_bundle_sha256"]
    assert isinstance(size, int) and not isinstance(size, bool), f"level_c_bundle_bytes is not an int: {size!r}"
    assert isinstance(sha, str) and re.fullmatch(HEX + "{64}", sha), f"level_c_bundle_sha256 is not 64 hex: {sha!r}"
    return size, sha


def _newest_provenance_row() -> tuple[str, int, str]:
    body = _section(README.read_text(encoding="utf-8"), "## Release Provenance")
    rows = [line for line in body.splitlines() if re.match(r"^\| v\d+\.\d+\.\d+ \|", line)]
    assert rows, "Release Provenance table has no version rows"
    versions = [tuple(int(x) for x in re.match(r"^\| v(\d+)\.(\d+)\.(\d+) \|", r).groups()) for r in rows]
    newest_index = max(range(len(rows)), key=lambda i: versions[i])
    assert newest_index == len(rows) - 1, "newest Release Provenance row is not the last row"
    row = rows[newest_index]
    cells = [c.strip() for c in row.strip().strip("|").split("|")]
    assert len(cells) == 5, f"unexpected Release Provenance row shape: {cells!r}"
    bundle_cell = cells[4]
    m = re.search(
        r"Level-C idemcore-flight-recorder-level-c\.tar\.gz: `(" + HEX + r"{8,64})` \(([0-9][0-9,]*) bytes\)",
        bundle_cell,
    )
    assert m, f"newest Release Provenance row has no Level-C bundle SHA-256 and size: {bundle_cell!r}"
    return cells[0], int(m.group(2).replace(",", "")), m.group(1)


def test_level_c_package_is_consistent_across_scorecard_readme_manifest_and_provenance():
    version, prov_size, prov_sha = _newest_provenance_row()
    readme_section = _section(README.read_text(encoding="utf-8"), "## Evidence Manifest")
    sources = {
        "scorecard_latest.json synced_from": _scorecard_level_c(),
        "README.md Evidence Manifest": _package_line(readme_section, "README.md Evidence Manifest"),
        "evidence/MANIFEST.md": _package_line(MANIFEST.read_text(encoding="utf-8"), "evidence/MANIFEST.md"),
        f"README.md Release Provenance newest row ({version})": (prov_size, prov_sha),
    }
    sizes = {name: size for name, (size, _) in sources.items()}
    assert len(set(sizes.values())) == 1, f"Level-C byte sizes differ: {sizes}"

    full = {name: sha for name, (_, sha) in sources.items() if len(sha) == 64}
    assert len(full) >= 3, f"expected full SHA-256 values: {sources}"
    assert len(set(full.values())) == 1, f"Level-C SHA-256 values differ: {full}"
    reference = next(iter(full.values()))
    for name, (_, sha) in sources.items():
        assert len(sha) >= 8 and reference.startswith(sha), f"{name}: SHA-256 {sha} does not match {reference}"

    for name, (size, sha) in sources.items():
        assert str(size) not in STALE_SIZE_TOKENS and f"{size:,}" not in STALE_SIZE_TOKENS, (
            f"{name}: stale Level-C size {size}"
        )
        assert not sha.startswith(STALE_SHA_PREFIX), f"{name}: stale Level-C SHA-256 {sha}"

    # The current package lines must not carry the stale v0.2.0 release link either.
    for where, section in (
        ("README.md Evidence Manifest", readme_section),
        ("evidence/MANIFEST.md", MANIFEST.read_text(encoding="utf-8")),
    ):
        links = re.findall(r"^- GitHub Release: (\S+)", section, flags=re.M)
        assert len(links) == 1, f"{where}: expected one GitHub Release link, found {links}"
        assert links[0].endswith("/releases/tag/" + version), (
            f"{where}: GitHub Release link {links[0]} does not point to newest release {version}"
        )
