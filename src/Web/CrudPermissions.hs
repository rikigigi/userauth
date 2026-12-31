{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | Permission logic for the Generic CRUD Handler.
--
-- This module contains the PURE permission-checking logic that the
-- CRUD handlers use. It is separated from the Yesod-specific rendering
-- so it can be unit-tested without a web server.
--
-- SECURITY: Every function here is a permission gate. The CRUD handlers
-- call these functions before performing any action. The actual
-- enforcement also happens at the DB layer (defense in depth).
module Web.CrudPermissions
    ( -- * Permission checks
      CrudAction (..)
    , crudCanCreate
    , crudCanReadRow
    , crudCanEditRow
    , crudCanDeleteRow
    , crudCanList

      -- * Self-modification prevention
    , canModifyUser
    , isSystemUser

      -- * Privilege escalation prevention
    , canAssignRole
    , canEditRoleFlags
    , canGrantPermission

      -- * UI visibility helpers
    , showEditButton
    , showDeleteButton
    , showNewButton
    ) where

import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Database.Persist (Key, ToBackendKey)
import Database.Persist.Sql (SqlBackend)

import qualified DbAuth
import qualified AuthModel
import Web.Context
    ( RequestContext (..)
    , ctxActor
    , ctxUserId
    , ctxCanRead
    , ctxCanWrite
    , ctxCanReadRow
    , ctxCanWriteRow
    , ctxCanSomeRow
    )

-- | A CRUD action (for permission checks).
data CrudAction
    = CrudList       -- ^ List all rows
    | CrudRead       -- ^ Read one row
    | CrudCreate     -- ^ Create a new row
    | CrudUpdate     -- ^ Update a row
    | CrudDelete     -- ^ Delete a row
    deriving (Eq, Show)

-- | Can the actor create new rows of this entity?
--
-- SECURITY: Requires table-level write permission on the entity.
crudCanCreate
    :: RequestContext
    -> Text              -- ^ entity name
    -> Bool
crudCanCreate ctx entity = ctxCanWrite ctx entity

-- | Can the actor list rows of this entity?
--
-- SECURITY: Requires either table-level read OR row-level access
-- (self-scope or row-scope) on the entity.
crudCanList
    :: RequestContext
    -> Text              -- ^ entity name
    -> Bool
crudCanList ctx entity =
    ctxCanRead ctx entity || ctxCanSomeRow ctx DbAuth.ActRead entity

-- | Can the actor read this specific row?
--
-- SECURITY: Checks row-level read permission. Fail-closed.
crudCanReadRow
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e)
    => RequestContext -> Proxy e -> Key e -> e -> Bool
crudCanReadRow = ctxCanReadRow

-- | Can the actor edit (update) this specific row?
--
-- SECURITY: Checks row-level write permission on the row.
-- For User entities, also prevents self-editing.
crudCanEditRow
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e)
    => RequestContext -> Proxy e -> Key e -> e -> Bool
crudCanEditRow ctx p k row =
    ctxCanWriteRow ctx p k row

-- | Can the actor delete this specific row?
--
-- SECURITY: Same as edit for most entities. For User entities,
-- also prevents self-deletion and system user deletion.
crudCanDeleteRow
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e)
    => RequestContext -> Proxy e -> Key e -> e -> Bool
crudCanDeleteRow ctx p k row =
    ctxCanWriteRow ctx p k row

-- | Can the actor modify this specific user?
--
-- SECURITY: Prevents:
--   * Self-modification (privilege escalation)
--   * Modifying the system user (bootstrap admin)
canModifyUser
    :: RequestContext
    -> Key AuthModel.User     -- ^ target user
    -> AuthModel.User         -- ^ target user record
    -> Bool
canModifyUser ctx targetKey targetUser =
    targetKey /= ctxUserId ctx  -- cannot modify yourself
    && AuthModel.userIdent targetUser /= "system"  -- cannot modify system
    && ctxCanWriteRow ctx (Proxy :: Proxy AuthModel.User) targetKey targetUser

-- | Is this the system user?
isSystemUser :: AuthModel.User -> Bool
isSystemUser u = AuthModel.userIdent u == "system"

-- | Can the actor assign (or revoke) this role for a user?
--
-- SECURITY: Privilege escalation prevention, the role-assignment twin of
-- the grants path's rule (\"you cannot grant a permission you do not
-- have yourself\"): assigning a role hands the target every grant the
-- role carries, so the role's full effective grant set must be covered
-- by the acting user's own effective grants. Concretely:
--
--   1. the actor needs \"UserRole\" write (to touch memberships at all), and
--
--   2. every grant of the role - its 'AuthGrant' rows plus its pattern
--      flags ('roleReadAll' \/ 'roleWriteAll' \/ 'roleSelfRead' /
--      'roleSelfWrite', materialized by 'DbAuth.rolePatternGrants') -
--      must be covered by one of the actor's grants:
--
--        * same entity, or the actor's \"*\" wildcard,
--        * an actor scope at least as wide (table ⊇ row, table ⊇ self;
--          row and self only cover themselves: a row grant on one row
--          must not open every \"own row\", and a self grant must not
--          open someone else's row),
--        * read\/write no stronger than the actor's (a write implies
--          read, as everywhere in the evaluator).
--
-- Consequences: identical grants need no special case (they cover
-- themselves); a weaker role (read-only where the actor has
-- read\/write) is fine; anything the role has beyond the actor is an
-- error; the admin wildcard covers everything; an empty role is
-- assignable by anyone with \"UserRole\" write. The check is symmetric
-- on purpose: revoking a role whose grants exceed the actor's is
-- denied too (a delegated manager must not be able to strip the admin
-- role from the real admins). Everything else a role is (its name,
-- its description) carries no permissions and needs no check.
canAssignRole
    :: RequestContext
    -> AuthModel.Role          -- ^ the role to assign or revoke
    -> [DbAuth.Grant]      -- ^ the role's 'AuthGrant' rows, as evaluator grants
    -> Bool
canAssignRole ctx role roleRowGrants =
    -- Check 1: can write UserRole
    ctxCanWrite ctx "UserRole"
        -- Check 2: the role's effective grant set is covered by the actor's
        && all (grantCoveredBy (DbAuth.actorGrants (ctxActor ctx)))
               (roleRowGrants ++ DbAuth.rolePatternGrants role)

-- | Whether one grant of a role to be assigned is covered by one of
-- the acting user's grants (see 'canAssignRole' for the exact rules).
grantCoveredBy :: [DbAuth.Grant] -> DbAuth.Grant -> Bool
grantCoveredBy actorGrants roleGrant =
    any covers actorGrants
  where
    covers a =
        (DbAuth.gEntity a == "*" || DbAuth.gEntity a == DbAuth.gEntity roleGrant)
            && scopeCovers (DbAuth.gScope a) (DbAuth.gScope roleGrant)
            && (not (grantsRead roleGrant) || grantsRead a)
            && (not (DbAuth.gWrite roleGrant) || DbAuth.gWrite a)
    -- a write implies read, like everywhere in the evaluator (unparsed
    -- rows from raw SQL cannot smuggle in a write without a read)
    grantsRead g = DbAuth.gRead g || DbAuth.gWrite g
    scopeCovers DbAuth.TableScope _ = True -- table scope covers any scope
    scopeCovers (DbAuth.RowScope rk) (DbAuth.RowScope rk') = rk == rk'
    scopeCovers DbAuth.SelfScope DbAuth.SelfScope = True
    scopeCovers _ _ = False

-- | Whether the actor may apply this edit to a role's pattern flags
-- ('roleReadAll' / 'roleWriteAll' / 'roleSelfRead' / 'roleSelfWrite').
--
-- SECURITY: Privilege escalation prevention, the flag-editing twin of
-- 'canAssignRole'. Only flags RAISED (False to True) matter: lowering
-- power is always fine. A raised flag hands every future holder of the
-- role a wildcard grant (materialized by 'DbAuth.rolePatternGrants'),
-- so every grant the raise adds must be covered by the acting user's
-- own effective grants - the same coverage rule as 'canAssignRole'.
-- The admin wildcard covers everything; nobody below it can raise
-- writeAll on their own role. Role creation reuses this: pass a role
-- record with all four flags False as the \"before\" value (only the
-- flags are read).
canEditRoleFlags
    :: RequestContext
    -> AuthModel.Role          -- ^ the role before the edit
    -> AuthModel.Role          -- ^ the role after the edit (only the flags matter)
    -> Bool
canEditRoleFlags ctx old new =
    all (grantCoveredBy (DbAuth.actorGrants (ctxActor ctx))) raisedGrants
  where
    -- only the raises: a flag that stays set, or gets cleared, adds nothing
    raised =
        new
            { AuthModel.roleReadAll = AuthModel.roleReadAll new && not (AuthModel.roleReadAll old)
            , AuthModel.roleWriteAll = AuthModel.roleWriteAll new && not (AuthModel.roleWriteAll old)
            , AuthModel.roleSelfRead = AuthModel.roleSelfRead new && not (AuthModel.roleSelfRead old)
            , AuthModel.roleSelfWrite = AuthModel.roleSelfWrite new && not (AuthModel.roleSelfWrite old)
            }
    raisedGrants = DbAuth.rolePatternGrants raised

-- | Can the actor grant this permission?
--
-- SECURITY: Privilege escalation prevention. The actor cannot grant
-- a permission they don't have themselves.
canGrantPermission
    :: RequestContext
    -> Text              -- ^ entity to grant on
    -> DbAuth.Action     -- ^ action to grant
    -> Bool
canGrantPermission ctx entity action =
    let target = DbAuth.Target entity Nothing Nothing
    in DbAuth.can (ctxActor ctx) action target

-- | Should the edit button be shown for this row?
--
-- SECURITY: UI hint only. The actual enforcement is at the DB layer.
-- But it prevents users from seeing buttons they can't use.
showEditButton
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e)
    => RequestContext -> Proxy e -> Key e -> e -> Bool
showEditButton = crudCanEditRow

-- | Should the delete button be shown for this row?
showDeleteButton
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e)
    => RequestContext -> Proxy e -> Key e -> e -> Bool
showDeleteButton ctx p k row =
    crudCanDeleteRow ctx p k row

-- | Should the "New" button be shown?
showNewButton
    :: RequestContext
    -> Text              -- ^ entity name
    -> Bool
showNewButton = crudCanCreate
