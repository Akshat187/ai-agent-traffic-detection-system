# SentinelTrace Chrome Extension

See if behaviour on any website looks **human, bot, or AI agent** — without
changing that website's code. The extension watches mouse, scroll, clicks and
typing timing in your browser and asks SentinelTrace for a verdict. It does
not read passwords.

> Website owners who want to protect their own site still use the hosted
> `sentinel.js` script tag (see `../docs/EMBED.md`), because visitors will not
> install an extension. This extension is for testing and demos.

## Install (2 minutes)

1. Unzip `sentineltrace-extension.zip`.
2. Open Chrome and go to `chrome://extensions`.
3. Turn on **Developer mode** (top right).
4. Click **Load unpacked** and select the unzipped `extension` folder.
5. Pin **SentinelTrace** from the puzzle-piece menu.
6. Open any website, move the mouse / scroll / click for a few seconds,
   then click the SentinelTrace icon. You will see HUMAN, BOT, AI AGENT or
   UNCERTAIN, with confidence and risk score. The toolbar badge also updates
   (HUM / BOT / AI / UNC).

## One server setting (owner only, once)

The live server only accepts this exact extension. Its ID is fixed by the
`key` in `manifest.json`:

```
pniljcaakjijdlipnbbfcnbcmlnlgcoa
```

In Railway → `sentineltrace-api` → Variables, set:

```
EXTENSION_ALLOWED_ORIGINS=chrome-extension://pniljcaakjijdlipnbbfcnbcmlnlgcoa
```

Then deploy. Until this is set, the popup honestly shows
"Extension not allowed by server yet" (HTTP 403) instead of a fake verdict.

## Notes

- Default server: `https://sentineltrace-api-production.up.railway.app`
  (change it in the popup settings for a local server).
- On SentinelTrace's own demo pages the extension steps aside so the site's
  own SDK is not double-counted.
- `<all_urls>` access is needed because a tester must be able to check any
  website. Do not ship this extension to customers.
