# Typed Unix-permission tables, not polymorphic pointers

The Unix permission model attaches to any participating table. The
codebase already uses polymorphic pointers (`entity name + SQL row key`)
for AuditEntry and UserSubject, so the obvious design was a generic
`UnixPerm(entity, refRowId, ...)` table pair. We decided against
polymorphic SQL here: each participating entity gets real columns
(`ownerUserId` optional, `ownerMode`, `othersMode`) and a derived side
table `<Entity>GroupPerm` with a typed foreign key, generated at Template
Haskell time by a new `ModelGen.withUnixPermTables` marker, mirroring the
existing `withRevisionTables` pattern.

## Considered options

- Polymorphic `UnixPerm`/`RowGroupPerm` tables (like AuditEntry): rejected
  because the codebase owner prefers avoiding polymorphism in SQL when a
  typed alternative exists, and this layer is queried on every access
  check.
- Extra columns on the protected entity itself: rejected — group modes are
  multi-valued and need a side table anyway.

## Consequences

- Adding a participating table is an easy, non-destructive migration
  (`ALTER TABLE ADD COLUMN` + one new side table).
- The access-decision algorithm stays generic and pure, parameterized
  over the assembled facts.
