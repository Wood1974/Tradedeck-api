Frozen TEST-KEY Shield export samples. NONE of these came from a phone: they were made by Shield's own sealing code
(copied in vendor/shield-verify) with a throw-away P-256 key. Copied from the marketplace repo's tests/fixtures.
- shield-export-ok: two-record chain, signatures valid, one photo (record 2) included and matching.
- shield-export-tampered: a signed field (time) edited after signing.
- shield-export-tampered-photo: photo bytes swapped for a different image.
- shield-export-no-photo: valid chain, no image bytes.
- not-a-shield-export: an old Vault-style file.
