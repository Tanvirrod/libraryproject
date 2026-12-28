# পাঠাগার — Web Edition

A responsive, server-backed personal book library. Each account has its own books, favorites and reading history. Books are stored on the server and can be accessed from phones and computers using the same account.

## Run locally

Install Node.js 22.13 or newer (Node 24 recommended). In this folder run:

    node server.js

Open http://localhost:3000 . For access on the same Wi-Fi, use http://YOUR-PC-LAN-IP:3000 on the phone. Your firewall must allow the port. Local HTTP is for trusted networks only.

## Publish on the internet

Deploy this folder to a hosting service that runs Node.js or Docker.

- Build command for Node: no build step is required.
- Start command: node server.js
- Set PORT to the port supplied by your host if needed.
- Attach persistent storage and set DATA_DIR to its absolute path.
- Enable HTTPS and set COOKIE_SECURE=true in the hosted environment.
- Run one server instance with its persistent volume. Use the HTTPS address supplied by your host on any device.

Docker builds are also supported. Mount a writable persistent volume at /data. The container listens on port 3000. The host must provide HTTPS termination for public use.

## Storage and operation

The SQLite database contains accounts, sessions and uploaded books. Back up the database using SQLite's backup facility or stop the server before copying the entire data directory. Without persistent storage, books can disappear when the host restarts or redeploys. The app supports PDF and UTF-8 TXT uploads up to 50 MB each. TXT reading position is saved. PDF rendering depends on browser support and has an open-in-new-tab option.

Passwords are salted and hashed with scrypt. Sessions use HTTP-only, SameSite cookies. Public deployment requires HTTPS. For a public service with many users, add operational monitoring, stronger distributed rate limiting, account recovery and a backup schedule. There is no email recovery or admin panel in this version.
