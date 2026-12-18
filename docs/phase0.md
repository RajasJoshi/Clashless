# Phase 0 setup

Phase 0 answers four questions before any app code is written:

| # | Question | Command |
|---|----------|---------|
| 1 | Will my company let my own app read my work calendar through Microsoft Graph? | `microsoft` |
| 2 | Does my own Google OAuth client work, and does its sign-in last past 7 days? | `google` |
| 3 | Does the Proton share link parse, and how long until a new event shows up in it? | `proton`, `proton-watch` |
| 4 | Do Teams meetings arrive with a join link I can show? | `teams` |

You need three things set up once: an Entra app registration (Microsoft), a Google Cloud OAuth client, and a Proton share link. Each one gives you a value to put in `.env` (copy `.env.example`) or in fish with `set -x`.

Everything here is read-only. Nothing is written to any calendar.

---

## 1. Microsoft: Entra app registration

The app signs in as you with delegated permission `Calendars.Read`. It is a public client: there is no client secret, which is what a desktop and phone app needs.

### Register the app

You can register it in any Entra tenant you control. Your company's tenant works if you are allowed to register apps there. If you are not, a free Azure account gives you a personal directory to register it in. Because the app is multitenant, your work account can still sign in to it.

1. Open https://entra.microsoft.com and go to **Applications > App registrations > New registration**.
2. **Name:** `Clashless (dev)`.
3. **Supported account types:** *Accounts in any organizational directory (Any Microsoft Entra ID tenant - Multitenant)*.
4. Leave the redirect URI empty for now and press **Register**.
5. Copy **Application (client) ID** from the Overview page. That is `CLASHLESS_MS_CLIENT_ID`.

### Allow the two sign-in methods

1. **Authentication > Add a platform > Mobile and desktop applications.**
2. Add the custom redirect URI `http://localhost` (no port, no path). Microsoft accepts any port on it, which the browser flow needs.
3. Under **Advanced settings**, set **Allow public client flows** to **Yes**. The device code flow needs this.
4. Save.

### Add the permission

1. **API permissions > Add a permission > Microsoft Graph > Delegated permissions.**
2. Tick **Calendars.Read** and add it. `User.Read` is usually there already; that is fine.
3. Do **not** add any `.Shared`, `ReadWrite` or application permissions.

### Optional: pin your tenant

By default the check signs in through `organizations` (any work account). If your company's sign-in page misbehaves, set `CLASHLESS_MS_TENANT` to its tenant ID or domain (for example `contoso.com`).

### Run it

```fish
cargo run -p clashless-phase0 -- microsoft            # device code: type a code at microsoft.com/devicelogin
cargo run -p clashless-phase0 -- microsoft --flow browser   # or: opens your browser, PKCE on http://localhost
```

### If your company blocks consent

This is the most likely failure, and it is a real Phase 0 answer. Many companies only let users approve apps from verified publishers, or none at all. The check prints the AADSTS code and says so plainly. The common ones:

| Code | Meaning |
|------|---------|
| AADSTS90094, AADSTS90095 | Users cannot consent; an admin must approve the app |
| AADSTS65001 | Consent was never given (often after a declined or blocked prompt) |
| AADSTS65004 | You declined the consent prompt |
| AADSTS53003 | Conditional Access blocked the sign-in |
| AADSTS53000, AADSTS530003 | Sign-in only allowed from a company-managed device |

If you see a "Need admin approval" page, you can send a request from it if your company has the admin consent workflow switched on.

What to send IT (fill in the client ID):

> I'd like to use a personal open-source calendar app with my work calendar. It only reads my own calendar, keeps everything on my machine, and has no server. Could you approve it for my account?
>
> - Application (client) ID: `<CLASHLESS_MS_CLIENT_ID>`
> - Delegated permissions: Calendars.Read, offline_access, openid, profile, User.Read
> - No application permissions, no write access
>
> An admin can approve it under Enterprise applications, or by opening
> `https://login.microsoftonline.com/<tenant>/adminconsent?client_id=<CLASHLESS_MS_CLIENT_ID>`

**Fallback if IT says no:** Outlook on the web, **Settings > Calendar > Shared calendars > Publish a calendar**, choose *Can view all details*, and copy the ICS link. Clashless can read that like the Proton link (`proton --file` works on a downloaded copy to try it). Many companies switch publishing off too; if so, the roadmap's Microsoft source is blocked and that is the answer.

---

## 2. Google: your own OAuth client

Each user brings their own Google OAuth client, so Clashless never needs Google's app verification. The scope is `calendar.readonly`.

### Create the client

1. Open https://console.cloud.google.com and create a project, for example `clashless-dev`.
2. **APIs & Services > Library**, search **Google Calendar API**, press **Enable**.
3. Open **Google Auth Platform** (older consoles call it **OAuth consent screen**).
   - **Branding:** app name `Clashless (dev)`, your email as support and developer contact.
   - **Audience:** *External*.
   - **Data access:** add the scope `.../auth/calendar.readonly`.
4. **Clients > Create client**, application type **Desktop app**, name `Clashless desktop`.
5. Copy the client ID (`CLASHLESS_GOOGLE_CLIENT_ID`) and the client secret (`CLASHLESS_GOOGLE_CLIENT_SECRET`). Google calls the Desktop secret a secret, but it can't be kept secret in an installed app; still keep it out of git.

### Set the app to "In production" (important)

Under **Audience**, the publishing status starts as **Testing**. In Testing, Google lets only listed test users sign in, and their refresh tokens **expire after 7 days**, so the app would ask you to sign in every week.

Press **Publish app** to switch to **In production**. You do not need to submit for verification for your own use. When you sign in, Google shows "Google hasn't verified this app": choose **Advanced > Go to Clashless (dev) (unsafe)**. It is your own client, so this is expected. Unverified apps are capped at 100 users, which is fine for personal use.

### Run it

```fish
cargo run -p clashless-phase0 -- google                    # calendars ticked in Google Calendar
cargo run -p clashless-phase0 -- google --calendars all    # every calendar in your list
```

The browser opens, you sign in, and the redirect lands on `http://127.0.0.1:<random port>`. The refresh token goes into your keyring.

**Proving the token lasts:** about 8 to 10 days later, run

```fish
cargo run -p clashless-phase0 -- google --no-sign-in
```

If that still passes, the 7-day limit does not apply and question 2 is answered. If it fails with `invalid_grant` around day 7, the app is still in Testing.

---

## 3. Proton: share link and lag

### Get the link

1. Proton Calendar on the web, **Settings > Calendars**, pick the calendar.
2. Under **Share with anyone**, create a link with **Full view** (titles and details). *Limited view* only shows busy times, and the lag test needs titles.
3. Copy the link into `CLASHLESS_PROTON_ICS_URL`.

The link contains the key to that calendar. The checks never print it in full (only `https://calendar.proton.me/… (rest hidden)`), and `.gitignore` keeps `.env` out of git. If it ever leaks, delete the link in Proton and make a new one.

### Parse check

```fish
cargo run -p clashless-phase0 -- proton
```

This downloads the feed, expands repeating events (RRULE, EXDATE, moved and cancelled instances) for the window, and lists them. Compare the list with Proton's own view of the next 14 days.

### Lag check

1. Start the watch. It downloads the feed every 2 minutes and logs each download to `phase0-logs/proton-watch-<time>.csv`:

   ```fish
   cargo run -p clashless-phase0 -- proton-watch --match "Clashless lag test"
   ```

2. Right after it starts, create an event in Proton titled **Clashless lag test** (any date).
3. Leave it running. When the event first appears in the feed, the watch prints the delay and stops. It gives up after 24 hours (`--hours`).
4. Delete the test event afterwards.

The result is a range: the event appeared between two polls, so the true delay is between the lower and upper bound shown. Use `--interval 60` for a tighter range (it won't go below 30 seconds, to stay polite to Proton). Run it two or three times at different times of day.

Use `--keep-going` to keep polling after the event appears, for example to time how long an edit or a delete takes to show.

---

## 4. Teams join links

Uses the same Microsoft sign-in as check 1. You need at least one Teams meeting in the window; if there is none, create one with yourself in Outlook or Teams, or use `--days 30`.

```fish
cargo run -p clashless-phase0 -- teams
```

It lists each Teams meeting and where its join link was found:

- **link in onlineMeeting.joinUrl**: the reliable place. This is what the app will use.
- **link only in the body**: still usable, found by matching the invite text.
- **no link found**: the app could not offer a Join button for that meeting.

---

## Recording results

Run everything at once with `cargo run -p clashless-phase0 -- all`. It prints one combined agenda, each verdict, and the gate.

Write the answers into the roadmap's Phase 0 section:

| Question | Result | Notes |
|----------|--------|-------|
| Microsoft work account through Graph | pass / blocked (AADSTS code) | IT asked on: |
| Google sign-in still valid after 8+ days | pass / fail | |
| Proton link parses | pass / fail | |
| Proton delay | e.g. 15 to 17 min | runs: |
| Teams join links | n of m found in joinUrl | |

**Gate to Phase 1:** Google and Microsoft both return events, the Proton link parses, and the Proton delay is measured and acceptable to you.
