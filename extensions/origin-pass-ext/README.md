# Origin Pass — Browser Autofill Extension (MV3)

Zero-cloud browser autofill & TOTP extension talking strictly to your unlocked local **Origin Shield** via Chrome/Firefox Native Messaging (`io.origin.shield.pass`). Web pages can never access Origin Shield's HTTP port or session token.

## Setup (3 Steps)

1. Load this directory unpacked in Chrome, Chromium, or Brave:
   - Open `chrome://extensions`
   - Enable **Developer mode**
   - Click **Load unpacked** and select `/home/ikaaros/Coding/Gold/origin-envelope/extensions/origin-pass-ext`
   - Copy the generated extension ID (32 lowercase letters).

2. Register the Native Messaging host manifest:
   ```bash
   origin pass install-native-host --browser chrome --extension-id <YOUR_EXTENSION_ID>
   ```
   *(Supports `--browser chrome | chromium | brave | firefox`.)*

3. Start & unlock `origin shield`, then click the **Origin Pass** extension icon (or press `Ctrl+Shift+L` / `Cmd+Shift+L`) on any login page to autofill username, password, and copy your live TOTP code.
