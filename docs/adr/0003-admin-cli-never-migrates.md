# The Admin CLI never runs migrations; the app's `-web` owns the schema

Each host application owns the
schema of its own live sqlite database: its `-web` executable runs the
full migration list (userauth + the app's domain tables) and
the seed at startup. The shared Admin CLI shipped by the userauth
library, `userauth-exe` (subcommands `bootstrap`, `user`, `role`,
`group`), never migrates: on a database without the userauth schema
every subcommand fails with a clear "start the application's `-web`
executable once first" error. (A different library's CLI may instead
migrate only its own tables when it is meant to be pointed at cold
backup copies where no `-web` has ever run — an idempotent no-op on a
live database the `-web` already migrated.) We chose the never-migrate
rule because user accounts only exist in a live application database
(bootstrap presupposes the `-web` ran once); a CLI that migrates its
target can silently "fix" a wrong file,
so the rule keeps schema ownership in exactly one place per database.

## Consequences

- Bootstrap order on a fresh deployment: start the app's `-web` once
  (migrate + seed), then `userauth-exe --db=FILE bootstrap` creates the
  first admin interactively.
- `userauth-exe` works unchanged against the database of any app using
  userauth; it touches only the userauth-owned
  tables, never an app's domain tables.
- App-level CLI flags that act on users (a host executable's
  `--create-user`, `--totp-exempt`, `--totp-require`) are thin delegations to the shared
  `Userauth.Cli` code; they keep running their app's own migrations
  first, because the app owns its full schema.
- The rule is per library: a CLI that intentionally migrates its own
  tables keeps doing so — do not "align" it by removing its migrations
  without re-reading its own design rationale.
