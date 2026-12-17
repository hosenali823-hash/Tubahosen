# APK Control Center — Mobile hosted starter

Use the dashboard from an Android phone browser. The phone does not need Docker or a computer; the backend runs on a hosted server.

## Deploy
1. Upload this folder to a private GitHub repository.
2. In Render, create a new Blueprint and select that repository.
3. Render reads `render.yaml`, creates a Docker web service and persistent disk.
4. In Render service Environment, set a strong `APK_DASHBOARD_PASSWORD`. `DASHBOARD_USER` defaults to `admin`.
5. Deploy, then open the service URL in Chrome on your Android phone.
6. In Chrome, use Add to Home screen for app-like access.

## APK signing
For signed output, securely provide your own keystore as `/opt/keys/release.jks` and set `APK_KEY_ALIAS` and `APK_KEY_PASSWORD`. Do not commit keystores or passwords to GitHub. If the original app's signing key is unavailable, the rebuilt APK will not install as an update over the original.

## Scope and safety
This is a starter for authorized APK resource inspection and text/XML edits. It is not a universal visual editor. It does not change remote server data or bypass app protections. APK uploads are sensitive: deploy privately, use a strong password, and do not upload apps you are not authorized to modify. Add rate limiting, file-size limits, isolated workers, malware scanning, and HTTPS before production use.
