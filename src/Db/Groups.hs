{-# LANGUAGE OverloadedStrings #-}
-- | Groups and group membership: the admin-managed
-- @Group@ \/ @UserGroup@ tables. All writes go through the library's
-- audited-write context (acting user, time, client IP) and its
-- authorization chokepoint ('Db.Versioned.assertWrite' - defense in depth
-- under the route-level admin gate, which the application adds later).
--
-- Cascade rules, decided here and pinned by @test\/GroupsSpec.hs@:
--
-- * removing a group removes its membership rows; the users are
--   untouched ('removeGroup');
--
-- * removing a user removes their membership rows (the generic
--   @user_id@ sweep of 'Db.Users.deleteUser' already covers the
--   membership table).
module Db.Groups
    ( createGroup
    , renameGroup
    , addGroupMember
    , removeGroupMember
    , removeGroup
    , getGroupByName
    , listGroups
    , groupMembers
    , groupsOfUser
    ) where

import Control.Monad (forM_)
import Control.Monad.IO.Class (MonadIO)
import Data.List (sortOn)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Aeson (Value)
import Database.Persist
    ( Entity (..)
    , Key
    , delete
    , deleteWhere
    , get
    , insert
    , replace
    , selectFirst
    , selectList
    , (==.)
    )
import Database.Persist.Sql
    ( SqlPersistT
    , fromSqlKey
    )
import qualified AuthModel
import qualified DbAuth

import Db.Versioned (AuditCtx (..), assertWrite, auditRow)

-- | The audit entry of a group write: entity \"Group\", the display key of
-- the group (name#row). Writes nothing when the group row is gone - every
-- caller audits BEFORE deleting the row it acts on (see 'removeGroup').
auditGroup
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.Group
    -> Text -- ^ action
    -> Maybe Text -- ^ note
    -> SqlPersistT m ()
auditGroup (AuditCtx actor now mip) gid action note = do
    mg <- get gid
    forM_ mg $ \g ->
        auditRow
            "Group"
            (fromSqlKey gid)
            ("group:" <> AuthModel.groupName g <> "#" <> T.pack (show (fromSqlKey gid)))
            action
            actor
            now
            note
            mip
            (Nothing :: Maybe Value)
            (Nothing :: Maybe Value)

-- | The audit entry of a membership write: entity \"UserGroup\", the
-- display key user+group#row (mirroring the UserRole entries).
auditUserGroup
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> Key AuthModel.Group
    -> Key AuthModel.UserGroup
    -> Text -- ^ action
    -> Maybe Text -- ^ note
    -> SqlPersistT m ()
auditUserGroup (AuditCtx actor now mip) uid gid kid action note =
    auditRow
        "UserGroup"
        (fromSqlKey kid)
        ( "usergroup:" <> T.pack (show (fromSqlKey uid))
            <> "+" <> T.pack (show (fromSqlKey gid))
            <> "#" <> T.pack (show (fromSqlKey kid))
        )
        action
        actor
        now
        note
        mip
        (Nothing :: Maybe Value)
        (Nothing :: Maybe Value)

-- | Create a group. Fails with 'Left' on an empty or duplicated name.
-- Audited. Admin-only enforcement is the application's route gate; the
-- acting user must still hold a write grant on \"Group\" (defense in
-- depth).
createGroup
    :: MonadIO m
    => AuditCtx
    -> Text -- ^ name
    -> SqlPersistT m (Either Text (Key AuthModel.Group))
createGroup (AuditCtx actor now mip) name
    | T.null name = pure (Left "group name must not be empty")
    | otherwise = do
        assertWrite actor (DbAuth.Target "Group" Nothing Nothing)
        m <- selectFirst [AuthModel.GroupName ==. name] []
        case m of
            Just _ -> pure (Left ("group already exists: " <> name))
            Nothing -> do
                k <- insert AuthModel.Group
                    { AuthModel.groupName = name
                    , AuthModel.groupCreatedAt = now
                    }
                auditGroup (AuditCtx actor now mip) k "create" (Just ("group created: " <> name))
                pure (Right k)

-- | Rename a group. Fails with 'Left' on an unknown group, an empty name
-- or a name already used by another group. Audited (the display keys of
-- the audit entries keep the name valid at the time of the write).
renameGroup
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.Group
    -> Text -- ^ new name
    -> SqlPersistT m (Either Text ())
renameGroup (AuditCtx actor now mip) gid name
    | T.null name = pure (Left "group name must not be empty")
    | otherwise = do
        assertWrite actor (DbAuth.Target "Group" (Just (fromSqlKey gid)) Nothing)
        mg <- get gid
        case mg of
            Nothing -> pure (Left "unknown group")
            Just g -> do
                m <- selectFirst [AuthModel.GroupName ==. name] []
                case m of
                    Just (Entity other _)
                        -- renaming to its own name changes nothing
                        | other == gid -> pure (Right ())
                        | otherwise -> pure (Left ("group already exists: " <> name))
                    Nothing -> do
                        let g' = g{AuthModel.groupName = name}
                        replace gid g'
                        auditGroup (AuditCtx actor now mip) gid "update" (Just ("group renamed: " <> AuthModel.groupName g <> " -> " <> name))
                        pure (Right ())

-- | Add a user to a group. Fails with 'Left' on an unknown user, an
-- unknown group or a duplicate membership. Audited.
addGroupMember
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> Key AuthModel.Group
    -> SqlPersistT m (Either Text (Key AuthModel.UserGroup))
addGroupMember (AuditCtx actor now mip) uid gid = do
    assertWrite actor (DbAuth.Target "UserGroup" Nothing Nothing)
    mu <- get uid
    mg <- get gid
    case (mu, mg) of
        (Nothing, _) -> pure (Left "unknown user")
        (_, Nothing) -> pure (Left "unknown group")
        (Just _, Just _) -> do
            m <- selectFirst [AuthModel.UserGroupUserId ==. uid, AuthModel.UserGroupGroupId ==. gid] []
            case m of
                Just _ -> pure (Left "the user is already a member of the group")
                Nothing -> do
                    k <- insert AuthModel.UserGroup
                        { AuthModel.userGroupUserId = uid
                        , AuthModel.userGroupGroupId = gid
                        , AuthModel.userGroupCreatedAt = now
                        }
                    auditUserGroup (AuditCtx actor now mip) uid gid k "create" (Just "member added")
                    pure (Right k)

-- | Remove a user from a group. Idempotent (the missing membership is not
-- an error, mirroring 'Db.Roles.unassignRole'). Audited when a row is
-- actually removed.
removeGroupMember
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> Key AuthModel.Group
    -> SqlPersistT m ()
removeGroupMember (AuditCtx actor now mip) uid gid = do
    m <- selectFirst [AuthModel.UserGroupUserId ==. uid, AuthModel.UserGroupGroupId ==. gid] []
    forM_ m $ \(Entity k _) -> do
        assertWrite actor (DbAuth.Target "UserGroup" (Just (fromSqlKey k)) Nothing)
        delete k
        auditUserGroup (AuditCtx actor now mip) uid gid k "delete" (Just "member removed")

-- | Remove a group AND its membership rows (the cascade rule: the
-- memberships die with the group, the users are untouched; the name is
-- free again afterwards). Fails with 'Left' on an unknown group. Audited,
-- once per removed membership plus once for the group itself.
removeGroup
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.Group
    -> SqlPersistT m (Either Text ())
removeGroup (AuditCtx actor now mip) gid = do
    assertWrite actor (DbAuth.Target "Group" (Just (fromSqlKey gid)) Nothing)
    mg <- get gid
    case mg of
        Nothing -> pure (Left "unknown group")
        Just g -> do
            members <- selectList [AuthModel.UserGroupGroupId ==. gid] []
            forM_ members $ \(Entity k ug) ->
                auditUserGroup
                    (AuditCtx actor now mip)
                    (AuthModel.userGroupUserId ug)
                    gid
                    k
                    "delete"
                    (Just "membership removed with the group")
            deleteWhere [AuthModel.UserGroupGroupId ==. gid]
            -- audited while the group row still exists (auditGroup reads
            -- it for the display key)
            auditGroup
                (AuditCtx actor now mip)
                gid
                "delete"
                (Just
                    ( "group deleted: " <> AuthModel.groupName g
                        <> " (" <> T.pack (show (length members)) <> " membership(s) removed)"
                    ))
            delete gid
            pure (Right ())

-- ------------------------------------------------------------- read paths

-- | Look up a group by name.
getGroupByName
    :: MonadIO m => Text -> SqlPersistT m (Maybe (Entity AuthModel.Group))
getGroupByName name = selectFirst [AuthModel.GroupName ==. name] []

-- | All groups, ordered by name.
listGroups :: MonadIO m => SqlPersistT m [Entity AuthModel.Group]
listGroups = do
    es <- selectList [] []
    pure (sortOn (AuthModel.groupName . entityVal) es)

-- | The memberships of a group, in join order.
groupMembers
    :: MonadIO m => Key AuthModel.Group -> SqlPersistT m [Entity AuthModel.UserGroup]
groupMembers gid = selectList [AuthModel.UserGroupGroupId ==. gid] []

-- | The groups a user belongs to, ordered by name.
groupsOfUser
    :: MonadIO m => Key AuthModel.User -> SqlPersistT m [Entity AuthModel.Group]
groupsOfUser uid = do
    memberships <- selectList [AuthModel.UserGroupUserId ==. uid] []
    let gids = map (AuthModel.userGroupGroupId . entityVal) memberships
    -- small data: one get per membership; a stale row pointing at a
    -- deleted group is dropped instead of crashing a list query
    gs <- mapM get gids
    pure . sortOn (AuthModel.groupName . entityVal) $
        [Entity k g | (k, Just g) <- zip gids gs]
