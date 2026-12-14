# Cylon SIEM UI mockup (2026-12-12)

A design proposal for the SIEM's web pages, made on a Claude Design canvas at Don's request. **Not built yet**: the
real pages are in `src/hunter_killer/api/templates/`. Living copy:
https://claude.ai/artifact/PcBBZVdJcf5MpBXMkCY1z8 (edit there, then copy the files here again).

- `Main.dc.html`: UDM Search. Black banner with CYLON (dark red, stretched, slanted) and a red scanner orb that
  sweeps back and forth with a fading trail; Search / Alerts / Rules / Health beside the UDM Search label; facet
  counts, results with GeoIP country and ASN, an event panel by UDM noun with pivot buttons.
- `Alert.dc.html`: alert detail for `ssh_bruteforce_then_success`: outcome values, the 15-minute match window,
  the events and the YARA-L rule.
- `canvas.json`: the canvas layout.

These are Design Component files: they render only inside the canvas editor (`./support.js` comes from it), not
as plain web pages. Sample data uses documentation addresses (RFC 5737) and ASNs (RFC 5398).
