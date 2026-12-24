# YouTube MosDNS rules

Source: https://github.com/kboghdady/youTube_ads_4_pi-hole (youtubelist.txt).

Converted to MosDNS v5 exact domain matching (full:), lowercase and deduplicated. The safe variant excludes googlevideo.com and all its subdomains. The full variant may disrupt normal video playback. Neither guarantees removal of in-stream ads.

Update with python3 scripts/convert-youtube.py. These files are independent subscriptions and do not change existing DNS configuration.
