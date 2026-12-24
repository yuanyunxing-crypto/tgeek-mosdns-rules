import re
from pathlib import Path
from urllib.request import urlopen

URL = "https://raw.githubusercontent.com/kboghdady/youTube_ads_4_pi-hole/refs/heads/master/youtubelist.txt"
with urlopen(URL, timeout=60) as response:
    source = response.read().decode("utf-8-sig")
domains = sorted({d for line in source.splitlines()
                  if re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", d := line.split("#", 1)[0].strip().lower())})
safe = [d for d in domains if d != "googlevideo.com" and not d.endswith(".googlevideo.com")]
if len(domains) < 100 or not safe:
    raise SystemExit("Unexpected upstream content; keeping existing rules")
root = Path(__file__).resolve().parents[1] / "rules"
root.mkdir(exist_ok=True)
for name, entries in (("youtube-ads.txt", domains), ("youtube-ads-safe.txt", safe)):
    (root / name).write_text("".join("full:" + d + "\n" for d in entries), encoding="utf-8")
    print(name, len(entries))
