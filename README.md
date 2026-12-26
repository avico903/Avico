# AVICO

AVICO is a small Node.js API server and Persian-language frontend.

## GitHub Pages preview

The GitHub Pages workflow publishes `server/public/` so the interface can be previewed at:

`https://avico903.github.io/Avico/`

GitHub Pages is static hosting only. Login, registration, card storage, order creation, and other API actions require the Node.js backend and are not enabled by the Pages preview.

## Run the backend

Requires Node.js 18 or newer.

```sh
cd server
cp .env.example .env
# Set ADMIN_PASSWORD, DEFAULT_RATE, and a real DEPOSIT_ADDRESS before production.
npm start
```

The backend listens on port 3000 by default. Configure a persistent, private `DATA_DIR` and `CARD_ENCRYPTION_KEY` in production. Generate a 32-byte encryption key with:

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Keep `.env`, the database, and encryption key out of source control and backups accessible to the public. Card data is sensitive; only collect it when there is a legitimate need and appropriate consent and compliance controls.
