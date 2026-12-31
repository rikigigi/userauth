# Authorization precedence: Grants over the Unix permission model

A host application's authorization stack has two coexisting layers: the pre-existing
role/Grant system (Role flags + AuthGrant rows) and the newly added Unix
permission model (owner/group/others + mode). We decided that the
role/Grant layer takes precedence and is always present: the effective
access verdict is resolved in the order (1) admin role flags, (2) matching
Grant, (3) Unix permission model if the table participates, (4) deny. A
Grant can override a Unix mode; a Unix mode can never take access away
from a holder of a Grant. The Unix model is an optional per-table opt-in
with a code-defined default mode, and for participating tables the "self"
scope of a Grant resolves against the Unix owner.

## Consequences

- Existing code and existing Grants keep working unchanged; no table is
  forced to participate.
- Revoking a Grant does not imply losing access if the Unix model still
  grants it — access reviews must consider both layers.
