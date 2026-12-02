# Deploying GlitchForge

Backend on Fly.io, frontend on Cloudflare Pages. Both have steps that
only you can do (account creation, payment details, logging in) - this
covers exactly what to run and in what order.

## 1. Backend (Fly.io)

```bash
# Install the CLI, then sign up / log in (your own account + card)
curl -L https://fly.io/install.sh | sh        # or: iwr https://fly.io/install.ps1 -useb | iex
fly auth signup   # or `fly auth login` if you already have an account

cd backend
fly launch --no-deploy   # detects the Dockerfile, asks for an app name + region
                          # it will offer to create fly.toml - say no, one's already here
```

Set the secrets it needs (never put real values in `fly.toml`, which is committed to git):

```bash
fly secrets set SECRET_KEY=$(openssl rand -hex 32)
fly secrets set NVD_API_KEY=your_nvd_key_here
# Once the Cloudflare Pages URL exists (step 2), come back and run:
fly secrets set FRONTEND_ORIGINS=https://your-project.pages.dev
```

Create the persistent volume for the SQLite databases (must match `fly.toml`'s `[[mounts]]` source name and region):

```bash
fly volumes create glitchforge_data --size 1 --region iad
```

Deploy:

```bash
fly deploy
fly status   # shows the live URL, e.g. https://glitchforge-xyz.fly.dev
```

The ML models (`backend/models/*.pkl`, `*.h5`) are gitignored but must
exist on disk when you run `fly deploy` - it builds from your local
files, not from git. If they're missing, train them first:
`py -m app.core.ml.stage2_train` (~5-10 min).

## 2. Frontend (Cloudflare Pages)

1. Push this repo to GitHub (if not already).
2. [dash.cloudflare.com](https://dash.cloudflare.com) -> Workers & Pages -> Create -> Pages -> connect the GitHub repo.
3. Build settings:
   - Root directory: `frontend`
   - Build command: `npm run build`
   - Output directory: `dist`
4. Environment variable (Pages project settings -> Environment variables):
   - `VITE_API_BASE_URL` = the Fly.io URL from step 1 (e.g. `https://glitchforge-xyz.fly.dev`)
5. Deploy. Cloudflare gives you a `*.pages.dev` URL.
6. Go back to Fly and set `FRONTEND_ORIGINS` to that URL (see step 1) so CORS allows it, then `fly deploy` again to pick it up.

## Notes

- **Cost**: the backend is configured to scale to zero when idle
  (`auto_stop_machines` in `fly.toml`), so cost stays low while traffic
  is light - you pay per-second only while a machine is actually
  running. The frontend on Cloudflare Pages is free.
- **Ownership verification stays on** (`REQUIRE_OWNERSHIP_VERIFICATION=true`
  in `fly.toml`) - real users will need to verify they own a target before
  scanning it, same as local testing this session.
- **Payments stay off** (`REQUIRE_PAYMENT=false`) - matches the "free to
  grow first" decision; flip it on later via `fly secrets set REQUIRE_PAYMENT=true`
  once Stripe is actually set up and pricing is ready.
- **Custom domain**: both Fly and Cloudflare Pages support attaching your
  own domain later; not required to go live.
