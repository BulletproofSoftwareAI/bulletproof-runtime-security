"""Add PyPI publisher SHA-256 digests to a CycloneDX SBOM.

For each component, read https://pypi.org/pypi/<name>/<version>/json and take the
publisher's own `digests.sha256` for one artifact: a py3-none-any wheel if one exists,
else the sdist, else the first file. The chosen file is recorded in a
`bulletproof:hash-source` property so the value is auditable.

Usage: python3 scripts/sbom_add_hashes.py <in.json> <out.json>   (in place is fine)
"""

import json
import sys
import urllib.request


def pick(urls: list[dict]) -> dict:
    for u in urls:
        if u["filename"].endswith("py3-none-any.whl"):
            return u
    for u in urls:
        if u["packagetype"] == "sdist":
            return u
    return urls[0]


def main(src: str, dst: str) -> None:
    with open(src, encoding="utf-8") as fh:
        bom = json.load(fh)
    missing = []
    for comp in bom["components"]:
        url = f"https://pypi.org/pypi/{comp['name']}/{comp['version']}/json"
        with urllib.request.urlopen(url, timeout=30) as resp:
            data = json.load(resp)
        if not data.get("urls"):
            missing.append(comp["name"])
            continue
        art = pick(data["urls"])
        comp["hashes"] = [{"alg": "SHA-256", "content": art["digests"]["sha256"]}]
        props = [p for p in comp.get("properties", []) if p["name"] != "bulletproof:hash-source"]
        props.append({"name": "bulletproof:hash-source", "value": f"pypi:{art['filename']}"})
        comp["properties"] = props
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2)
        fh.write("\n")
    hashed = sum(1 for c in bom["components"] if c.get("hashes"))
    print(f"{hashed} of {len(bom['components'])} components hashed; missing: {missing}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
