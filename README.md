# House Sitter Portal

House information and password-protected heating controller downloads. Downloads and protected resources are decrypted client-side using Web Crypto (`PBKDF2-HMAC-SHA256` + `AES-256-GCM`).

The plaintext `WiFi.jpeg` is git-ignored. To update the encrypted image, place it in the project root and run `node encrypt-wifi.mjs`. The script reads `.passphrase.local`, verifies it against the current manifest, and writes `downloads/wifi.jpeg.enc`. Re-run it whenever the image or portal password changes, after regenerating the manifest.
