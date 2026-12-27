# Family Cinema server

## Deploy
1. Make a private GitHub repository for the server.
2. Copy the *contents* of this folder into the repository root so `render.yaml` is at the top level.
3. In Render, choose **New → Blueprint** and select that repository. Review the plan and price shown by Render.
4. Set `OWNER_PASSWORD` to a strong value of at least 8 characters.
5. Deploy and open the HTTPS service URL for the owner dashboard.

## Checks
- Owner login accepts the configured password and rejects an incorrect one.
- Members can be added/removed; names are case-insensitively unique.
- The server rejects creation beyond 8 members, including concurrent add requests.
- Each member can hold only one of the 8 seats.

## Voice and database
Set `TURN_URL`, `TURN_USER`, and `TURN_PASS` to a TURN provider's credentials. STUN alone may not work on some cellular networks. Confirm PostgreSQL backup/retention settings on the selected Render plan. Voice is not recorded.

## Movie format
The server accepts HTTPS URLs whose path ends in `.mp4` or `.m3u8`. The owner dashboard controls loading, play/stop, seek, and 1x/2x speed for every connected phone.
