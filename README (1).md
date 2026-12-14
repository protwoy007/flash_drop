# FlashDrop

Send files from a Windows PC to a phone over the same Wi-Fi. Pick files, scan the QR code, the download starts. No upload, no cloud, no size limit.

## Run

1. Install Python 3 (tick "Add python.exe to PATH").
2. Double-click `run.bat`.
3. Press **Choose files**, then scan the QR code with your phone.

Allow Windows Firewall on Private networks the first time.

## Files

- `run.bat` starts the app
- `server.py` local server (Python standard library only)
- `index.html` PC page
- `qr.js` offline QR generator ([qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator), MIT)

All files sit in one folder, so they can be uploaded to GitHub with **Add file > Upload files**.
