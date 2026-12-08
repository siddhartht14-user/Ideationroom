# Ideation Room Planner

A 3D planner for ideation rooms, with accounts, projects and sharing.

## Files (all at the repository root)

- `index.html` — the whole app: landing/sign-in, projects page and the 3D planner.
- `api/index.js` — the server: accounts (name, email, 6-digit passcode), projects, sharing by email.
- `catalog.json` — the built-in product list. Each entry points to a `.glb` file at the root.
- `*.glb` — the product models.

## Deploy to Vercel

1. The repository is already on GitHub.
2. In Vercel: Add New → Project → import this repository. Framework: **Other**. Deploy.
3. In the Vercel project → Storage → create a **Postgres** database and connect it. This adds `DATABASE_URL`.
4. Redeploy once. Tables are created automatically on first use.

Until step 3 is done, sign-in shows "The database is not connected yet".

## Settings (Vercel → Project → Environment Variables)

- `REVIEW_EMAIL` and `REVIEW_PASSCODE` — seed a review login (e.g. your email and a 6-digit code). Leave unset for none. No passcode is stored in this repository.
- `HAWORTH_DOMAINS` — comma-separated email domains allowed to share projects. Default `haworth.com`.

## Built-in products

Edit `catalog.json`. One object per product:

```json
{ "key": "buzzitotem", "name": "BuzziTotem", "category": "acoustics", "mount": "floor", "file": "BuzziTotem.glb" }
```

- `category`: `furniture` or `acoustics` (the two browse tabs).
- `mount`: `floor`, `wall` or `ceiling` (how it is placed in 3D).
- `file`: the `.glb` filename at the repository root.
- `key`: a stable id — never change it once projects use the product.
- `icon` (optional): path to a product image to show on the tile instead of the category icon.

## How access works

- Anyone can create an account and their own projects.
- Only accounts on a Haworth email domain can share a project. The designer sees it after signing up with exactly the shared email address, and can edit it.
- Five wrong passcodes lock an account for 15 minutes.

## Known limits

- Email addresses are not verified. Whoever first registers an address owns it.
- No "forgot passcode" flow. A locked-out user needs their row removed from the `users` table.
- Models a user uploads in-session are not saved with a project; built-in products are.
- If two people edit the same project at once, the last save wins.
