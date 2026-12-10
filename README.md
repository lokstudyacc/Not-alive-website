# NOT ALIVE Guild Manager v17

A two-guild management dashboard for REBIRTH NA and SYNERGY NA with persistent SQLite storage, a two-stage approval process, and a refreshed gaming-inspired interface.

## Interface update (v17)
- Dark gaming command-center theme with gold accents and subtle animated grid lighting.
- Improved guild selection cards, dashboard stats, hover states, transitions, forms, tables, and mobile navigation.
- Reduced-motion accessibility support.

## Install
1. Extract the ZIP and open the `NOT_ALIVE_Guild_Manager_v16` folder.
2. Run `npm install`.
3. Copy `.env.example` to `.env`.
4. Set a long random `SESSION_SECRET`, and choose a strong `SERVER_ADMIN_USERNAME` and `SERVER_ADMIN_PASSWORD`.
5. Run `npm start`, then open `http://localhost:3000`.

## Approval workflow

### Admin accounts
- A prospective guild admin chooses a guild and uses **Create account**.
- The request is saved as pending; it does not activate an account or sign the person in.
- The server owner signs in at `/server.html` and approves or rejects it.
- Only approved admins can sign in.

### Member registrations
- A player chooses a guild and selects **Register as a guild member**.
- That guild's admin reviews the request under **Member approvals**.
- If approved, it moves to the server owner's queue.
- The server owner gives final approval. Only then is the player added to the guild roster.
- Either reviewer can reject at their stage.

## Database and backups
- Main database: `data/guilds.db`
- Session database: `data/sessions.db`
- Back up the entire `data` folder regularly. Existing admin, member, and announcement data is preserved; approval tables are created automatically.

## Security
- Admin passwords are stored as bcrypt hashes.
- Server-owner credentials are configured in `.env`.
- Do not expose this app publicly without HTTPS, a strong session secret, secure deployment settings, and regular backups.
