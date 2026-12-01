# L2 Account Closure Automation Suite

A local FastAPI application for finding one customer, reviewing correlated
records, independently deleting the account from three systems, and verifying
each deletion.

## Requirements

- Python 3.10 or newer
- Network access to the configured ForgeRock, CMDM, and CDL APIs
- macOS for `start.sh`, or Windows for `start.bat`

No endpoint or credential is built into the application. The server binds only
to `http://127.0.0.1:8000`.

## Start

On Windows, run:

```bat
start.bat
```

On macOS, make the launcher executable once and run it:

```bash
chmod +x start.sh
./start.sh
```

The launcher creates `.venv`, installs `requirements.txt`, opens the browser,
and starts Uvicorn on port 8000. If port 8000 is already in use (for example by
an older instance still running in another window), the launcher stops with a
message instead of opening the stale application; close the other window and
run it again. With no active credential session the browser is redirected to
`http://127.0.0.1:8000/setup`.

## API configuration

Start the application, then open `http://127.0.0.1:8000/setup`. Fill the
credential fields with the LastPass browser extension and select
**Save Credentials and Start Session**.

The **Private RSA JWK JSON** field is a masked single-line input (field name
`forgerock_private_jwk`) so the LastPass extension can autofill it like the
other secret fields. Store the JWK in the LastPass entry as the JSON object
(single-line or multi-line JSON; line breaks are removed when filled or
pasted, which keeps the JSON valid). A JWK saved as a quoted JSON string is
also accepted. You can still paste it manually from a secure note.

- Credentials are validated and kept **only in the memory of the running
  application process**. They are never written to JSON or any other file,
  environment variable, log or browser storage.
- The browser receives only an opaque, random session identifier in an
  `HttpOnly`, `SameSite=Strict`, `Path=/` cookie (`l2_credential_session`).
  The cookie is not marked `Secure` because the application is served over
  plain HTTP on the loopback interface.
- A credential session expires four hours after submission. During the final
  five minutes, if a user-initiated search, deletion, Wrap Up or Reset request
  is running, a warning offers **Stay for 10 minutes**. Each explicit
  confirmation adds ten minutes to the current deadline; this may repeat
  while work is in flight. There is no separate maximum duration. Without a
  confirmation, the deadline does not change, even during ongoing requests.
  Already-authorized work may finish, but no new requests can start.
  Closing or restarting the application also ends the session.
- Status/setup polling and the live console stream never qualify for an
  extension. Expiration purges credentials and customer workflow data when
  any already-authorized work finishes.
- Python cannot guarantee that secret strings are wiped from physical memory;
  the application drops every reference when a session ends and process
  termination releases the memory.
- Non-secret settings (URLs, paths, realm, ForgeRock OAuth client ID, scopes,
  tenant header name, timeouts, verification delay and comment template) are
  saved to `~/.l2_suite/settings.json`. The setup form restores saved timeouts,
  verification delay and comment template; fixed API settings are always read
  from `config/api-defaults.json`, not overridden by older saved settings.

The setup page has six credential fields, which the app never pre-fills or saves:
ForgeRock Service Account ID and Private RSA JWK JSON; CMDM Search Party
Password and Write Party Password; and CDL Client ID and Client Secret.
CMDM usernames and CDL Tenant ID are approved non-secret identifiers supplied
by `config/api-defaults.json`; do not store passwords or private keys there.

Credential session routes on port 8000:

| Route | Purpose |
| --- | --- |
| `GET /setup` | Credential setup form |
| `GET /api/v1/setup` | Defaults, saved non-secret settings and safe session status |
| `POST /api/v1/credentials` | Start a new credential session (JSON body, same origin only) |
| `GET /api/v1/credentials/status` | Safe session status; does not extend the session |
| `POST /api/v1/credentials/extend` | Add ten minutes during the final five minutes while a user-initiated request is in flight |
| `POST /api/v1/credentials/clear` | End the credential session |

An expired or missing credential session returns HTTP 401 with
`reauthentication_required: true`, a safe `reason` code and
`setup_url: "/setup"`.

Search, deletion and **Wrap Up**/**Reset** are eligible work only while in
flight. Page loads, static files, the live console stream, setup and status
checks do not qualify. Only clicking **Stay** changes the deadline.
The main page shows the remaining session time (refreshed from the backend
every minute, whenever the tab becomes visible and after every action) and an
**End credential session** button. During the final five minutes the
countdown is highlighted, and a Stay warning appears if eligible work is
running.
When the backend reports an expired or
missing session, every open tab returns to `/setup`. Starting a new session or
ending one also purges any customer workflow data held in memory.
The setup page rechecks session status on cross-tab notifications, when it
becomes visible, and every minute, so an old active-session notice is replaced.
When it observes an active session ending, it also clears its secret fields.
**End credential session** removes the stored credential reference and browser
session cookie; the old session cannot authorize further searches or deletions.
An operation already authorized may finish using its operation-local credentials
so that independent deletions are not interrupted. This does not revoke credentials
in the external systems or remove entries from LastPass; an extension may fill the
setup fields again, but submission is required to start another local session.

The application never reads or writes credential files. If
`~/.l2_suite/config.json` still exists from an earlier version, delete it.

Fixed non-secret API settings exported from the supplied Postman collections
are stored in `config/api-defaults.json`:

- ForgeRock base URL, token path, search path, delete path, realm, OAuth
  client ID and scopes
- CMD base URL, lookup path, soft-delete URL, source name, and Search/Write
  Party usernames
- CDL API base URL, association lookup/delete paths, policy details lookup
  path, OAuth2 token endpoint, and tenant
  header name, tenant ID, and optional scope (empty by default)

Edit these in `config/api-defaults.json`, then reload the setup page and start
a new credential session to apply them. They are no longer displayed as form
fields. Missing required fixed settings block submission with an error.
Request behavior and Completion comments remain editable as before.

The final **Completion comments** setting controls the text shown after a
successful workflow. It must contain `XXXXEMAILXXXX`; the application replaces
that placeholder with the identifier entered for the completed account.

CDL and ForgeRock paths may use `{frid}`. The value is URL encoded before the
request is sent.

### ForgeRock

- Signs a three-minute RS256 JWT assertion using the configured service account
  ID and private RSA JWK.
- Exchanges the assertion with the JWT bearer grant for the configured scopes.
- Searches `alpha_user` with `_queryFilter=userName eq "<email>"` and requires
  exactly one result. A zero-result search reports **Email not registered**.
- Displays the full name from `givenName` and `sn`, `userName`, `_id`,
  `frIndexedString1` as **Digital Id**, `frIndexedDate2`, `frIndexedDate1`,
  and `frUnindexedString1`.
- Uses `_id` as the FRID.
- Deletes the user at the configured `{frid}` path and verifies that a
  follow-up GET of that resource returns HTTP 404.

### CMDM

- Sends the separately configured lookup username and password headers with the XML
  `SearchPartyRequest`.
- Inserts the ForgeRock FRID in `forgeRockId`.
- Parses XML with `defusedxml` and displays GUID (`rowidObject`), full name,
  the `FRGRKID` identifier, and only active (`Active` or `Open-Active`) MPH,
  NC, VB, ASSOCMBR, ND, and JPH contract roles. Each policy is shown as the
  policy number followed by its product code in brackets, for example
  `9AAMOB8765H745 (Motor)`, then the role type. Inactive VIXA policies in
  those roles are listed separately with their contract status, even when
  other policies exist. Other inactive products are not listed. Inactive
  VIXA policies do not change deletion targets or require confirmation.
- Shows **Has No Active Policies** when no qualifying roles exist.
- After validating the search GUID and FRID, sends the SOAP `getPartyRequest`
  to the configured Write Party URL using the existing Write Party username
  and password in the SOAP authentication header. The request inserts the
  search GUID in `RequestParameters/rowidObject`, leaves `forgeRockId` empty,
  and sets `brandFlag` to `y`; no additional credentials are required.
- Requires Get Party `messageCode` to equal `00-SUCCESS` and its
  `ResponseParameters/rowidObject` to match the search GUID. Within each
  `Party/PartyContractRole/Contract`, checks `BrandUsage/brandCode` for the
  exact value `BEAM` and reads that same contract's `contractNumber`.
  Each match appears as **67890 is a CDL BEAM Policy** after the active
  policies in the CMDM card and in the formatted copy summary. This additional
  lookup includes all contract statuses and roles, not just active policies.
  No BEAM section appears when the lookup succeeds without matches.
- Get Party HTTP, SOAP or XML errors appear separately as **BEAM policy
  lookup failed**; existing CMDM search details, active-policy listings and
  deletion rules remain unchanged. The live console records the request
  timing and status without logging the credential-bearing SOAP request.
- Shows **FRID not found in CMDM** when the service returns its exact
  no-records message, skips only CMDM deletion, and continues ForgeRock and
  CDL deletion.
- Blocks every deletion and requires manual investigation unless CMDM returns
  exactly one party, one `rowidObject`, and one `FRGRKID` matching the
  ForgeRock `_id`. When CMDM returns multiple FRIDs, the CMDM card and
  formatted customer details list them alongside the blocking message.
- When active VIXA and non-VIXA policies coexist, displays **The account
  contains active VIXA policy along with other active policies.** and keeps
  **Confirm Delete** available. Selecting it opens a Yes/No confirmation.
  **Yes** runs the full ForgeRock, CMDM, and CDL deletion, skipping any system
  where the FRID is absent. **No** only closes the confirmation; nothing is
  deleted and the customer details remain on screen. The delete API rejects these
  accounts with HTTP 409 unless the request includes `"confirmed": true`.
- For one or more VIXA-only active policies, skips ForgeRock and deletes
  independently from CMDM and CDL. Active non-VIXA policies retain the
  original ForgeRock, CMDM, and CDL deletion flow.
- Soft-deletes the FRGRKID association with separate delete credentials in
  both Basic authentication and the SOAP authentication block.
  `interactionTime` is generated in GMT as `DDMMYYYYHHMMSS`, and the lookup
  GUID is reused.
- Requires `messageCode` to equal `00-SUCCESS` before treating the CMDM
  deletion as successful.
- Verifies deletion by repeating the CMD search and confirming that no
  `FRGRKID` identifier matches.

### CDL

- For each policy number associated with the FRID, calls the policy details
  endpoint using `GET /api/v1/policies?policyNumber=...` by default, with the
  same bearer token and tenant header. The review shows the matching policy's
  top-level status after the number, and adds **BEAM** if either policy event
  identifies it. Other product identifiers aren't displayed.
- If details are unavailable or the response doesn't uniquely match the
  number, the association remains visible with **Status unavailable**.
  Details lookups are for the review only; they don't change deletion or
  verification rules. Raw policy details aren't shown in the live console.

- Obtains a token with the OAuth2 client credentials grant and HTTP Basic
  client authentication.
- Sends the configured tenant header on lookup and deletion.
- Displays only `userId` and each `policyNumber` in the `policies` array.
- If the policy lookup returns a valid empty `policies` array, skips CDL
  deletion and reports **SKIPPED** with "No policy associations found in CDL".
  No CDL deletion or verification request is sent in this case; the other
  systems retain their existing deletion rules. A non-empty array still
  counts as associations even if its entries have no displayable policy number.
- Deletes with `{"deletePartyAssociation": true}` at the configured `{frid}`
  path.
- Verifies deletion by repeating the GET and requiring an empty `policies`
  array.
- Reports a missing CDL record as skipped rather than failed.

Across all systems, a confirmed missing FRID produces a **SKIPPED** outcome
with `deleted=false`, `verified=true`, and no manual-intervention requirement.
The system-specific status and message are displayed in the UI. Lookup or
service errors are still reported as failures and are never treated as missing
records.

The review area provides copy controls for every displayed value and a
formatted, copyable summary grouped by ForgeRock, CMDM, and CDL.

CMD and CDL lookups run concurrently after ForgeRock returns the FRID. All
three deletions run independently, so one failure never prevents either of the
remaining systems from running, except for the intentional CMDM-only VIXA
workflow.

After a workflow completes without failed or manual-intervention outcomes, the
UI shows a copyable **Comments** panel using the configured template. **Reset**
beside the deletion control performs the same backend and frontend data purge
as **Wrap Up** without executing a deletion.

After deletion finishes, a separate **Deletion summary** panel above Comments
lists only systems with verified successful deletions, in CMDM, CDL, ForgeRock
order. For example: `FRID: "FRIDVALUE" ("EMAILADDRESS") - Deleted from CMDM and ForgeRock`.
It uses the FRID and username returned by ForgeRock, not the current search
input. Skipped and failed systems are excluded; if none succeeded, the panel
stays hidden. Its copy icon copies the exact text. A new search, workflow
Reset, Wrap Up, or credential-session end clears it.

The **Reset** beside **Search** clears and focuses only the email/login search
field. It does not purge the current review, outcomes, or credential session.

## Local data and security

- No log or audit files are written. Deletion outcomes exist only in the
  browser and in backend memory until **Wrap Up** or **Reset**; record any
  outcome needed for operational records manually before wrapping up.
- Authorization headers, signed JWT assertions, bearer tokens, client
  credentials, and OAuth token responses are never written to the console.
- Outbound HTTPS uses the operating system certificate trust store. This
  supports organization-managed certificate authorities and TLS-inspecting
  corporate proxies without disabling certificate verification.
- ForgeRock and the public CDL OAuth endpoint honor the workstation proxy
  configuration. Private CMD and CDL API hosts bypass the proxy and connect
  directly, because they resolve only on the internal network.
- The ForgeRock private JWK submitted through `/setup` is held only in
  memory and is never written to disk.
- Generated ForgeRock and CDL access tokens are created per search or
  deletion, held only in memory for that operation, and discarded when it
  finishes. Failed requests are not retried automatically.
- Requests must use the `127.0.0.1` or `localhost` host name. State-changing
  requests from another origin (including other local ports) are rejected,
  request bodies are size-limited, and responses carry `nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and
  `frame-ancestors 'none'` headers. No CORS access is granted.
- Run a single Uvicorn process without `--workers` or `--reload` (as
  `start.bat`/`start.sh` do); credential sessions live in that process only.
  Disconnecting from AVD does not end a session, but the four-hour deadline
  still applies unless extended by explicit Stay confirmations during active
  work; signing out or stopping the application ends it.
- The raw payload console is browser-memory only and is cleared by **Wrap Up**.
- **Wrap Up** also purges every in-memory workflow session on the backend.

## Development tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```
# AccountClosureSuite
Web Application which is used to automate the account closure process for Digital L2 support to fulfil Account closure requests.
