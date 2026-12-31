{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | Roles and authorization grants: the seed path (idempotent role,
-- membership and grant creation) and the audited administration writes.
module Db.Roles
    ( ensureRole
    , ensureRoleMembership
    , ensureRoleGrant
    , Grantee (..)
    , createGrant
    , removeGrant
    , createRole
    , updateRole
    , assignRole
    , unassignRole
    ) where

import Control.Monad (forM_)
import Control.Monad.IO.Class (MonadIO)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (UTCTime)
import Data.Aeson (Value)
import Database.Persist
    ( Entity (..)
    , Key
    , delete
    , get
    , insert
    , replace
    , selectFirst
    , (==.)
    )
import Database.Persist.Sql
    ( SqlPersistT
    , fromSqlKey
    )
import qualified AuthModel
import qualified DbAuth

import Db.Versioned (AuditCtx (..), assertWrite, auditRow, rowKey)

-- | Idempotent role creation (seed path, no audit: it bootstraps the
-- permission system itself).
ensureRole
    :: MonadIO m
    => UTCTime -> Text -> Text -> Bool -> Bool -> Bool -> Bool -> SqlPersistT m (Key AuthModel.Role)
ensureRole now name description readAll writeAll selfRead selfWrite = do
    m <- selectFirst [AuthModel.RoleName ==. name] []
    case m of
        Just (Entity k _) -> pure k
        Nothing -> insert AuthModel.Role
            { AuthModel.roleName = name
            , AuthModel.roleDescription = Just description
            , AuthModel.roleReadAll = readAll
            , AuthModel.roleWriteAll = writeAll
            , AuthModel.roleSelfRead = selfRead
            , AuthModel.roleSelfWrite = selfWrite
            , AuthModel.roleCreatedAt = now
            , AuthModel.roleUpdatedAt = now
            }

-- | Idempotent role membership (seed path).
ensureRoleMembership
    :: MonadIO m => UTCTime -> Key AuthModel.User -> Key AuthModel.Role -> SqlPersistT m (Key AuthModel.UserRole)
ensureRoleMembership now uid rid = do
    m <- selectFirst [AuthModel.UserRoleUserId ==. uid, AuthModel.UserRoleRoleId ==. rid] []
    case m of
        Just (Entity k _) -> pure k
        Nothing -> insert AuthModel.UserRole
            { AuthModel.userRoleUserId = uid
            , AuthModel.userRoleRoleId = rid
            , AuthModel.userRoleCreatedAt = now
            }

-- | Idempotent role grant (seed path).
ensureRoleGrant
    :: MonadIO m
    => UTCTime
    -> Key AuthModel.Role
    -> Text
    -> DbAuth.Scope
    -> Bool
    -> Bool
    -> SqlPersistT m (Key AuthModel.AuthGrant)
ensureRoleGrant now rid entity scope rd wr = do
    let (scopeText, mRowKey) = DbAuth.scopeToColumns scope
    m <- selectFirst
        [ AuthModel.AuthGrantRoleId ==. Just rid
        , AuthModel.AuthGrantEntity ==. entity
        , AuthModel.AuthGrantScope ==. scopeText
        , AuthModel.AuthGrantRowKey ==. mRowKey
        ]
        []
    case m of
        Just (Entity k _) -> pure k
        Nothing -> insert AuthModel.AuthGrant
            { AuthModel.authGrantUserId = Nothing
            , AuthModel.authGrantRoleId = Just rid
            , AuthModel.authGrantEntity = entity
            , AuthModel.authGrantScope = scopeText
            , AuthModel.authGrantRowKey = mRowKey
            , AuthModel.authGrantCanRead = rd
            , AuthModel.authGrantCanWrite = wr
            , AuthModel.authGrantCreatedAt = now
            }

-- Authorization administration ---------------------------------------------------
--
-- Grants and roles are written only through these functions: each one
-- validates, authorizes (the acting user must be able to write the
-- touched entity, 'assertWrite' inside - defense in depth on top of the
-- route-level gate) and audits.

-- | Who a grant is attached to: exactly one of a user or a role.
data Grantee = GranteeUser (Key AuthModel.User) | GranteeRole (Key AuthModel.Role)

-- | Create one grant. Validates: exactly one grantee, known entity (or
-- \"*\"), self scope only on self-capable entities, row key exactly when
-- the scope is \"row\". Normalizes canWrite to imply canRead. Audited.
-- The application supplies its 'DbAuth.AuthRegistry' for the entity
-- validation.
createGrant
    :: MonadIO m
    => DbAuth.AuthRegistry
    -> AuditCtx
    -> Grantee
    -> Text
    -> DbAuth.Scope
    -> Bool
    -> Bool
    -> SqlPersistT m (Either Text (Key AuthModel.AuthGrant))
createGrant registry (AuditCtx actor now mip) grantee entity scope rd wr
    | not (entity == "*" || entity `elem` DbAuth.registryKnownEntities registry) =
        pure (Left ("unknown entity: " <> entity))
    | scope == DbAuth.SelfScope
        && entity /= "*"
        && entity `notElem` DbAuth.registrySelfCapableEntities registry =
        pure (Left ("self scope is not meaningful on entity: " <> entity))
    | otherwise = do
        assertWrite actor (DbAuth.Target "AuthGrant" Nothing Nothing)
        let (scopeText, mRowKey) = DbAuth.scopeToColumns scope
            (uid, rid) = case grantee of
                GranteeUser u -> (Just u, Nothing)
                GranteeRole r -> (Nothing, Just r)
            rd' = rd || wr
            grantRow = AuthModel.AuthGrant
                { AuthModel.authGrantUserId = uid
                , AuthModel.authGrantRoleId = rid
                , AuthModel.authGrantEntity = entity
                , AuthModel.authGrantScope = scopeText
                , AuthModel.authGrantRowKey = mRowKey
                , AuthModel.authGrantCanRead = rd'
                , AuthModel.authGrantCanWrite = wr
                , AuthModel.authGrantCreatedAt = now
                }
        k <- insert grantRow
        let refKey =
                "grant:" <> entity <> "/" <> scopeText <> "#"
                    <> T.pack (show (rowKey k))
        auditRow "AuthGrant" (rowKey k) refKey "create" actor now Nothing mip (Nothing :: Maybe Value) (Just grantRow)
        pure (Right k)

-- | Remove one grant (audited with the before snapshot).
removeGrant
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.AuthGrant
    -> SqlPersistT m ()
removeGrant (AuditCtx actor now mip) k = do
    assertWrite actor (DbAuth.Target "AuthGrant" (Just (fromSqlKey k)) Nothing)
    m <- get k
    case m of
        Nothing -> pure ()
        Just g -> do
            delete k
            let refKey =
                    "grant:" <> AuthModel.authGrantEntity g <> "/" <> AuthModel.authGrantScope g
                        <> "#" <> T.pack (show (fromSqlKey k))
            auditRow "AuthGrant" (fromSqlKey k) refKey "delete" actor now Nothing mip (Just g) (Nothing :: Maybe Value)

-- | Create a role (audited).
createRole
    :: MonadIO m
    => AuditCtx
    -> Text
    -> Maybe Text
    -> Bool
    -> Bool
    -> Bool
    -> Bool
    -> SqlPersistT m (Either Text (Key AuthModel.Role))
createRole (AuditCtx actor now mip) name description readAll writeAll selfRead selfWrite = do
    assertWrite actor (DbAuth.Target "Role" Nothing Nothing)
    m <- selectFirst [AuthModel.RoleName ==. name] []
    case m of
        Just _ -> pure (Left ("role already exists: " <> name))
        Nothing -> do
            k <- insert AuthModel.Role
                { AuthModel.roleName = name
                , AuthModel.roleDescription = description
                , AuthModel.roleReadAll = readAll
                , AuthModel.roleWriteAll = writeAll
                , AuthModel.roleSelfRead = selfRead
                , AuthModel.roleSelfWrite = selfWrite
                , AuthModel.roleCreatedAt = now
                , AuthModel.roleUpdatedAt = now
                }
            auditRow "Role" (fromSqlKey k) ("role:" <> name <> "#" <> T.pack (show (fromSqlKey k))) "create" actor now Nothing mip (Nothing :: Maybe Value)
                (Just AuthModel.Role{AuthModel.roleName = name, AuthModel.roleDescription = description, AuthModel.roleReadAll = readAll, AuthModel.roleWriteAll = writeAll, AuthModel.roleSelfRead = selfRead, AuthModel.roleSelfWrite = selfWrite, AuthModel.roleCreatedAt = now, AuthModel.roleUpdatedAt = now})
            pure (Right k)

-- | Update a role (audited, bumps updatedAt).
updateRole
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.Role
    -> AuthModel.Role
    -> SqlPersistT m ()
updateRole (AuditCtx actor now mip) k new = do
    assertWrite actor (DbAuth.Target "Role" (Just (fromSqlKey k)) Nothing)
    mold <- get k
    let new' = new{AuthModel.roleUpdatedAt = now}
    -- no data change (the updatedAt column aside): nothing is written
    if maybe False (\old -> new'{AuthModel.roleUpdatedAt = AuthModel.roleUpdatedAt old} == old) mold
        then pure ()
        else do
            replace k new'
            auditRow "Role" (fromSqlKey k) ("role:" <> AuthModel.roleName new' <> "#" <> T.pack (show (fromSqlKey k))) "update" actor now Nothing mip mold (Just new')

-- | Give a user a role (audited; idempotent).
assignRole
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> Key AuthModel.Role
    -> SqlPersistT m ()
assignRole (AuditCtx actor now mip) uid rid = do
    assertWrite actor (DbAuth.Target "UserRole" Nothing Nothing)
    m <- selectFirst [AuthModel.UserRoleUserId ==. uid, AuthModel.UserRoleRoleId ==. rid] []
    case m of
        Just _ -> pure ()
        Nothing -> do
            k <- insert AuthModel.UserRole
                { AuthModel.userRoleUserId = uid
                , AuthModel.userRoleRoleId = rid
                , AuthModel.userRoleCreatedAt = now
                }
            auditRow "UserRole" (fromSqlKey k)
                ("userrole:" <> T.pack (show (fromSqlKey uid)) <> "+" <> T.pack (show (fromSqlKey rid)) <> "#" <> T.pack (show (fromSqlKey k)))
                "create" actor now (Just "role assigned") mip (Nothing :: Maybe Value) (Nothing :: Maybe Value)

-- | Remove a role from a user (audited; idempotent).
unassignRole
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> Key AuthModel.Role
    -> SqlPersistT m ()
unassignRole (AuditCtx actor now mip) uid rid = do
    m <- selectFirst [AuthModel.UserRoleUserId ==. uid, AuthModel.UserRoleRoleId ==. rid] []
    forM_ m $ \(Entity k _) -> do
        assertWrite actor (DbAuth.Target "UserRole" (Just (fromSqlKey k)) Nothing)
        delete k
        auditRow "UserRole" (fromSqlKey k)
            ("userrole:" <> T.pack (show (fromSqlKey uid)) <> "+" <> T.pack (show (fromSqlKey rid)) <> "#" <> T.pack (show (fromSqlKey k)))
            "delete" actor now (Just "role removed") mip (Nothing :: Maybe Value) (Nothing :: Maybe Value)
