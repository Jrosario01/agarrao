"""Build time only: download one Whisper model, pinned by commit, and check every file's
SHA-256 fingerprint against models.txt. Any mismatch stops the build. The box itself never
has a network connection."""

import hashlib
import sys
import urllib.request
from pathlib import Path

name, out = sys.argv[1], Path(sys.argv[2])
rows = [line.split() for line in Path(__file__).with_name("models.txt").read_text().splitlines()
        if line.strip() and not line.startswith("#")]
wanted = [row for row in rows if row[0] == name]
if not wanted:
    sys.exit(f"No model named {name!r} in models.txt")
out.mkdir(parents=True, exist_ok=True)
for _, repo, commit, filename, expected in wanted:
    url = f"https://huggingface.co/{repo}/resolve/{commit}/{filename}"
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as response, open(out / filename, "wb") as file:
        while chunk := response.read(1 << 20):
            digest.update(chunk)
            file.write(chunk)
    if digest.hexdigest() != expected:
        sys.exit(f"Fingerprint mismatch for {filename}: refusing this model.")
    print(f"{filename}: fingerprint matches")
