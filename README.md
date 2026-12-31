# userauth

Standalone authentication, authorization, and audit library for Haskell
[Yesod](https://www.yesodweb.com/) applications, backed by
[persistent](https://www.stackbuilders.com/tutorials/haskell/persistent-primer/)
+ SQLite. MIT licensed.

## What it provides

- **Authentication primitives** (`Auth`): Argon2id password hashing in PHC
  format (`hashPasswordText` / `verifyPasswordText`), a TOTP second factor
  (RFC 4226 HOTP / RFC 6238 TOTP, HMAC-SHA1, 30 s step, 6 digits) implemented
  directly on crypton, an RFC 4648 Base32 codec, `otpauth://` enrollment URIs
  with QR rendering (terminal ASCII via `qrAscii`, inline SVG via `qrSvg`),
  the login decision (`checkLogin`) and a fixed-window per-ident login
  throttle (`ThrottleState`, `throttleAllows`, ...).
- **Database model** (`AuthModel`, entities defined in `config/models`):
  users, user subjects, roles, user-role membership, auth grants, groups,
  group membership and audit entries. Every mutation goes through an audited
  write path that records the acting user, timestamp, client IP and
  before/after row snapshots.
- **Authorization** (`DbAuth`, `UnixPerm`, `Db.Users`, `Db.Roles`,
  `Db.Groups`, `Db.UnixPerm`): role pattern flags plus grant rows with
  table/row/self scopes, an optional per-table Unix-style
  owner/group/others permission model, fail-closed decisions, and an
  authorized query builder (`Web.Query`) that filters every query by the
  actor's row-level permissions with no unfiltered escape hatch. The
  precedence between the grant layer and the Unix model is documented in
  `docs/adr`.
- **Versioned writes** (`Db.Versioned`, `ModelGen`): the "current +
  revision" pattern with restore, generated at Template Haskell time
  (`withRevisionTables`, `withUnixPermTables`).
- **Web pages** (`Userauth.Web.*`): site-polymorphic Yesod pages for
  login/logout, account self-service (status, password change, TOTP
  enrollment with QR code), user administration (list, create, detail,
  password reset, delete), role and group administration, grant forms, and
  an audit page plus home-page feed. The host application mounts them by
  implementing the `UserAdminSite` typeclass (`Userauth.Web.Site`): its own
  routes, nav layout, login throttle, request context, entity registry and
  TOTP issuer label.
- **Shared widgets and assets** (`Web.Table`, `Userauth.Web.Widgets`,
  `Userauth.Web.Styles`, `Userauth.Web.Static`, `Userauth.Web.StaticFiles`):
  a sortable table widget, date-range and CSRF form widgets, shared
  Bootstrap-based CSS, and static files embedded in the binary and written
  to the app's static dir at startup (create-if-not-present, never
  overwrite; the reader refuses symlinks and paths escaping the static dir).
- **Admin CLI** (`userauth-exe`, `Userauth.Cli`): host-agnostic command-line
  administration over a SQLite file — `bootstrap`, `user`, `role` and
  `group` subcommands. It **never runs migrations**: the schema of a live
  application database belongs to the host application's web executable
  (see `docs/adr/0003-admin-cli-never-migrates.md`).

## Requirements and build

- [Stack](https://haskellstack.org/) (developed with 3.11.1); the pinned
  snapshot in `stack.yaml` provides GHC 9.12.4 and all dependencies.
- `stack build` — builds the library and the `userauth-exe` executable.
- `stack test` — the hspec + QuickCheck suite: RFC test vectors for
  Base32/HOTP/TOTP, property tests of the pure access decision, integration
  tests over temporary SQLite databases, and pure rendering tests of the
  web pages.

## Usage in a host application

1. Depend on `userauth` and define your domain entities in persistent
   syntax, referencing `AuthModel.UserId` where a table needs an
   acting-user foreign key. Migrate your schema from your app's web
   executable, as usual.
2. Implement `UserAdminSite` for your Yesod site — routes for the shared
   pages, `uaLayout`, `uaThrottle`, `uaRequireActor`, `uaRequestContext`,
   `uaAuthRegistry`, `uaTotpIssuer`, ... — and render the shared pages.
3. Create the first admin interactively after the schema exists:

   ```
   userauth-exe --db=FILE bootstrap
   ```

   Further administration: `userauth-exe --db=FILE user list`,
   `... user create IDENT`, `... role create NAME`, `... group add IDENT GROUP`,
   etc. (the full subcommand list is documented in the `Userauth.Cli`
   module header.)

The default TOTP issuer label is `Auth.defaultTotpIssuer` (`"userauth"`);
set `uaTotpIssuer` to label authenticator enrollments with your own app's
name.

## Design documentation

`docs/adr/` records the key design decisions: grant-layer precedence over
the Unix permission model (`0001`), typed Unix-permission side tables
(`0002`), and why the Admin CLI never runs migrations (`0003`).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Riccardo Bertossa.

### Third-party components

- **Bootstrap 5.3.9** (MIT) — vendored minified CSS/JS under
  `static-embed/vendor/bootstrap/` with their license headers inline; also
  loadable from the jsDelivr CDN via `Userauth.Web.Styles.bootstrapCDN`.
- **browser-image-compression v2.0.2** (MIT, Copyright (c) 2019 Donald
  Chan) — `static-embed/vendor/browser-image-compression.js`; its license
  text ships next to it as `browser-image-compression.LICENSE.txt`.
- `static-embed/vendor/receipt-crop.js` is first-party library code (receipt
  corner-crop / perspective-correction math) shipped as a static asset and
  unit-tested with node via `receipt-crop.test.js`.
